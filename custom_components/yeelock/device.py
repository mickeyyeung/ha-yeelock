"""Yeelock device."""

import asyncio
import hashlib
import hmac
import logging
import uuid
from time import time

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from bleak import BleakClient
from bleak.exc import BleakError
from bleak_retry_connector import establish_connection
from homeassistant.components import bluetooth
from homeassistant.const import CONF_API_KEY, CONF_MAC, CONF_MODEL, CONF_NAME
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr

from .const import (
    CONF_AUTO_UNLOCK_LOW_BATTERY,
    CONF_AUTO_UNLOCK_LOW_BATTERY_THRESHOLD,
    DEFAULT_AUTO_UNLOCK_LOW_BATTERY,
    DEFAULT_AUTO_UNLOCK_LOW_BATTERY_THRESHOLD,
    DOMAIN,
    LOCKER_KIND,
    UUID_COMMAND,
    UUID_NOTIFY,
)


_LOGGER = logging.getLogger(__name__)

# --- Yeelock Pro -----------------------------
# The BLE frame is always 20 bytes: a signed prefix followed by a signature.
# Which signature scheme is used ("identy") is derived from the ble_sign_key
# length and, for 16-char keys, the lock model:
#   identy 0  16-char key, legacy model      -> HMAC-SHA1
#   identy 2  16-char key, new model         -> AES-128-ECB (key + 8 zero bytes)
#   identy 1  48-char key (8 end-time + 40)  -> HMAC-SHA1 over trailing 40 hex
#   identy 3  40-char key (8 end-time + 32)  -> AES-128-ECB over trailing 32 hex
# For identy 1/3 the first 8 hex chars of the key are a grant-expiry timestamp
# that is embedded into the frame (bytes 6..10).
_AES_PAD_CONST = "EAAgtKbFHAwwnbHS"
_NEW_MODELS = {"ZWT01YSB", "ZNGS09YSB", "ZNGS09YSBHW", "ZNGS18YSB"}
_ZNGS_SERIES = {"ZNGS09YSB", "ZNGS09YSBHW", "ZNGS18YSB"}


def _varint(value: int) -> list[int]:
    """Big-endian base-128 varint, matching the mini-program's h()."""
    if value == 0:
        return [0]
    out: list[int] = []
    first = True
    v = value
    while v != 0:
        byte = v & 0x7F
        if not first:
            byte |= 0x80
        v >>= 7
        out.append(byte)
        first = False
    return out[::-1]


def _str_to_hex_charcode(text: str) -> str:
    """charCodeAt().toString(16) per char, no zero-padding (matches app)."""
    return "".join(format(ord(c), "x") for c in text)


def _aes_ecb_encrypt(key: bytes, plaintext: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()



class YeelockDeviceEntity:
    """Entity class for the Yeelock devices."""

    _attr_has_entity_name = True

    def __init__(self, yeelock_device, hass: HomeAssistant):
        """Init entity with the device."""
        self.hass = hass
        self.device: Yeelock = yeelock_device
        self._attr_unique_id = f"{yeelock_device.mac}_{self.__class__.__name__}"
        self._last_action = None  # Track last requested action

    @property
    def device_info(self):
        """Shared device info information."""
        return {
            "identifiers": {(DOMAIN, self.device.mac)},
            "connections": {(dr.CONNECTION_BLUETOOTH, self.device.mac)},
            "name": self.device.name,
            "manufacturer": self.device.manufacturer,
            "model": self.device.model,
        }


class Yeelock:
    """Yeelock class."""

    def __init__(self, config: dict, hass: HomeAssistant) -> None:
        """Initialize device."""
        self._hass = hass
        self._device = None
        self._lock = None
        self._battery_sensor = None
        self._client = None
        self._connecting = False
        self._connect_lock = asyncio.Lock()
        self._connected = False
        self.mac = config.get(CONF_MAC)
        self.name = config.get(CONF_NAME)
        self.key = config.get(CONF_API_KEY)
        self.model = config.get(CONF_MODEL, None)
        self.manufacturer = "Yeelock"
        self.battery_level = None
        self._last_action = None
        self.auto_unlock_low_battery = config.get(
            CONF_AUTO_UNLOCK_LOW_BATTERY,
            DEFAULT_AUTO_UNLOCK_LOW_BATTERY,
        )
        self.auto_unlock_low_battery_threshold = config.get(
            CONF_AUTO_UNLOCK_LOW_BATTERY_THRESHOLD,
            DEFAULT_AUTO_UNLOCK_LOW_BATTERY_THRESHOLD,
        )
        self._auto_unlock_triggered = False
        # --- adaptive signing-scheme selection ---
        # For 16-char keys we cannot tell identy 0 (HMAC-SHA1) from identy 2
        # (AES-ECB) by key length alone, and the cloud's model string does not
        # always match the mini-program's model list. So we try one, and if the
        # lock answers 0xFF (signature rejected) we retry once with the other
        # and remember whichever works.
        self._identy_confirmed: int | None = None
        self._identy_try_index = 0
        self._last_request: tuple | None = None

    async def disconnect(self):
        """Disconnect from the device."""
        _LOGGER.debug("Disconnected from %s", self.mac)
        if (self._client is not None) and self._client.is_connected:
            await self._client.disconnect()

    async def _connect(self):
        """Connect to the device.

        :raises BleakError: if the device is not found
        """
        async with self._connect_lock:
            if self._client is not None and self._client.is_connected:
                return

            self._connecting = True
            try:
                self._device = bluetooth.async_ble_device_from_address(
                    self._hass, self.mac, connectable=True
                )
                if not self._device:
                    raise BleakError(
                        f"A device with address {self.mac} could not be found."
                    )
                _LOGGER.debug("Connecting to %s", self.mac)
                self._client = await establish_connection(
                    BleakClient,
                    self._device,
                    self.mac,
                    max_attempts=3,
                )
                _LOGGER.debug("Connected to %s", self.mac)
                await self._client.start_notify(
                    uuid.UUID(UUID_NOTIFY), self._handle_data
                )
                _LOGGER.debug("Listening for notifications from %s", self.mac)
            finally:
                self._connecting = False

    async def _handle_data(self, sender, value):
        """Handle data notifications."""
        _LOGGER.debug("Received notification from %s (len=%s)", sender, len(value))
        if not value:
            _LOGGER.warning("Received empty notification from %s", sender)
            return
        new_state = None
        first_byte = value[0]

        # Anything other than a signature rejection means the scheme worked.
        if first_byte != 0xFF:
            self._note_identy_worked()

        # Lock change successes
        # Unlocking
        if first_byte == 0x2:
            new_state = "unlocking"

        # Unlocked
        elif first_byte == 0x3:
            new_state = "unlocked"
            await self._query_battery_after_transaction()

        # Locking
        elif first_byte == 0x4:
            new_state = "locking"

        # Locked
        elif first_byte == 0x5:
            new_state = "locked"
            await self._query_battery_after_transaction()

        # Lock change failures
        # Invalid signing key
        elif first_byte == 0xFF:
            if await self._retry_with_next_identy():
                # A retry is in flight; don't report failure yet.
                return
            _LOGGER.error(
                "Invalid signing key (model=%r, key_len=%s, identy=%s)",
                self.model,
                len(self.key),
                self._current_identy(),
            )
            new_state = "jammed"

        # Time needs to be synced
        elif first_byte == 0x9:
            _LOGGER.info("Lock reported time drift; syncing time")
            await self.time_sync()
            if self._last_action:
                _LOGGER.debug("Retrying last action after time sync: %s", self._last_action)
                await self.locker(self._last_action)
                self._last_action = None

        # Battery response notification
        elif first_byte == 0x7:
            if len(value) > 6:
                self.battery_level = value[6]
                _LOGGER.debug("Received battery level: %s%%", self.battery_level)
                if self._battery_sensor is not None:
                    await self._battery_sensor._update_battery_level(self.battery_level)

                await self._maybe_auto_unlock_low_battery()
            else:
                _LOGGER.warning(
                    "Battery notification too short (len=%s) from %s",
                    len(value),
                    sender,
                )

        # Unknown notification received
        else:
            _LOGGER.warning("Unknown notification received (0x%02x)", first_byte)

        # Update to the new lock state, if we have one
        if new_state is not None:
            _LOGGER.debug("Notified of %s", new_state)
            if self._lock is not None:
                await self._lock._update_lock_state(new_state)

    def _identy_candidates(self) -> list[int]:
        """Signing schemes worth trying, best guess first.

        Key length pins the scheme except for 16-char keys, where both the
        legacy HMAC (identy 0) and the newer AES (identy 2) are possible; the
        model string only reorders the guesses, it is not authoritative.
        """
        length = len(self.key)
        if length == 16:
            return [2, 0] if self.model in _NEW_MODELS else [0, 2]
        if length == 48:
            return [1]
        if length == 40:
            return [3]
        raise ValueError(
            f"Unexpected ble_sign_key length {length} (model {self.model!r})"
        )

    def _current_identy(self) -> int:
        """The signing scheme to use for the next frame."""
        if self._identy_confirmed is not None:
            return self._identy_confirmed
        candidates = self._identy_candidates()
        index = min(self._identy_try_index, len(candidates) - 1)
        return candidates[index]

    def _has_untried_identy(self) -> bool:
        """True when another signing scheme is still worth trying."""
        if self._identy_confirmed is not None:
            return False
        return self._identy_try_index + 1 < len(self._identy_candidates())

    def _key_material(self, identy: int) -> tuple[str, int | None]:
        """Split ble_sign_key into (key_hex, grant_expiry) for this scheme."""
        if identy in (0, 2):
            return self.key, None
        return self.key[8:], int(self.key[:8], 16)

    def _build_frame(
        self, command: int, unlock_option: int | None = None, authlock_dur: int = 0
    ) -> bytes:
        """Build a signed 20-byte command frame for any supported model.

        command is the opcode (0x01 lock/unlock, 0x06 battery, 0x08 time sync).
        unlock_option is the lock/unlock mode byte (0 unlock+lock, 1 unlock,
        2 lock); pass None for non-transactional commands.
        """
        identy = self._current_identy()
        key_hex, bzend_time = self._key_material(identy)
        timestamp = int(time())

        buf = bytearray(20)
        buf[0] = command
        if identy in (0, 2):
            buf[1] = 0x40 | identy
            buf[2:6] = timestamp.to_bytes(4, "big")
            data_pos = 6
        else:  # identy 1 or 3 carry a grant-expiry timestamp
            buf[1] = 0x80 | identy
            buf[2:6] = timestamp.to_bytes(4, "big")
            buf[6:10] = int(bzend_time).to_bytes(4, "big")
            data_pos = 10

        high = (buf[1] >> 4) & 0x0F
        low = buf[1] & 0x0F

        if command == 0x01 and unlock_option is not None:
            buf[data_pos] = unlock_option
            high += 1
            if self.model in _ZNGS_SERIES:
                for offset, byte in enumerate(_varint(authlock_dur)):
                    buf[data_pos + 1 + offset] = byte
                    high += 1
            buf[1] = ((high & 0x0F) << 4) | low

        signed_len = high + 2
        signed_hex = buf[:signed_len].hex()

        if identy in (0, 1):
            signature = hmac.new(
                bytes.fromhex(key_hex), bytes.fromhex(signed_hex), hashlib.sha1
            ).hexdigest()
        else:  # identy 2 or 3 -> AES-128-ECB, no padding
            aes_key_hex = key_hex + ("0000000000000000" if identy == 2 else "")
            pad_hex = _str_to_hex_charcode(_AES_PAD_CONST)
            block_hex = signed_hex + pad_hex[len(signed_hex):]
            signature = _aes_ecb_encrypt(
                bytes.fromhex(aes_key_hex), bytes.fromhex(block_hex)
            ).hex()

        frame_hex = signed_hex + signature[: 2 * (20 - signed_len)]
        _LOGGER.debug(
            "Built frame (identy=%s, model=%r, key_len=%s) opcode=0x%02x: %s",
            identy,
            self.model,
            len(self.key),
            command,
            frame_hex,
        )
        return bytes.fromhex(frame_hex)

    async def _retry_with_next_identy(self) -> bool:
        """Switch to the next signing scheme and replay the last command.

        Returns True when a retry was actually issued.
        """
        if not self._has_untried_identy() or self._last_request is None:
            return False

        self._identy_try_index += 1
        _LOGGER.info(
            "Signature rejected; retrying with signing scheme identy=%s",
            self._current_identy(),
        )
        request = self._last_request
        self._last_request = None  # avoid retry loops
        kind = request[0]
        if kind == "lock":
            await self.locker(request[1], _is_retry=True)
        elif kind == "battery":
            await self.update_battery(_is_retry=True)
        elif kind == "time":
            await self.time_sync(_is_retry=True)
        return True

    def _note_identy_worked(self) -> None:
        """Pin the signing scheme once the lock accepts a signature."""
        if self._identy_confirmed is None:
            self._identy_confirmed = self._current_identy()
            _LOGGER.info(
                "Signing scheme identy=%s accepted by %s",
                self._identy_confirmed,
                self.mac,
            )

    def _encrypt(self, unlock_mode):
        """Encrypt lock and unlock command packets."""
        return self._build_frame(0x01, unlock_option=int(unlock_mode, 16))

    def _encrypt_time(self):
        """Encrypt the time sync command packet."""
        return self._build_frame(0x08)

    def _encrypt_battery(self):
        """Encrypt the battery request command packet."""
        return self._build_frame(0x06)

    async def locker(self, kind, _is_retry: bool = False) -> None:
        """Lock, unlock and quick unlock the device."""
        self._last_action = kind  # Save action before attempting
        self._last_request = ("lock", kind)
        await self._connect()
        try:
            _LOGGER.debug("Locking")
            await self._client.write_gatt_char(
                uuid.UUID(UUID_COMMAND), bytearray(self._encrypt(LOCKER_KIND[kind]))
            )
        except BleakError as error:
            self._connected = False
            _LOGGER.error("BleakError: %s", error)
        # NOTE: battery is no longer queried here. The official mini-program
        # only requests it after the lock reports unlockDone/lockDone (see
        # _handle_data), i.e. once the lock has actually finished moving --
        # not immediately after the command is written while the lock is
        # still mid-transaction. Querying here raced a second signed frame
        # against the in-flight unlock/lock handshake.

    async def time_sync(self, _is_retry: bool = False) -> None:
        """Time sync and retry."""
        self._last_request = ("time",)
        await self._connect()
        try:
            # Sync the time
            _LOGGER.debug("Time sync start")
            await self._client.write_gatt_char(
                uuid.UUID(UUID_COMMAND), bytearray(self._encrypt_time())
            )
        except BleakError as error:
            self._connected = False
            _LOGGER.error("BleakError: %s", error)

    async def _query_battery_after_transaction(self) -> None:
        """Request battery level once a lock/unlock transaction has finished.

        Mirrors the official mini-program, which only issues the battery
        query after receiving unlockDone/lockDone (opcodes 0x3 / 0x5) --
        never while the lock/unlock handshake is still in flight.
        """
        if self._battery_sensor is None:
            return
        try:
            await self.update_battery()
        except BleakError as error:
            # Don't let a battery-query failure mask the lock state change
            # that was just successfully processed.
            _LOGGER.warning("Post-transaction battery query failed: %s", error)

    async def update_battery(self, _is_retry: bool = False) -> None:
        """Request battery level from the lock over BLE."""
        self._last_request = ("battery",)
        try:
            await self._connect()
            _LOGGER.debug("Requesting battery level")
            await self._client.write_gatt_char(
                uuid.UUID(UUID_COMMAND), bytearray(self._encrypt_battery())
            )
        except BleakError as error:
            self._connected = False
            _LOGGER.error("BleakError: %s", error)
        except Exception as error:  # pragma: no cover - backend-specific transient failures
            self._connected = False
            _LOGGER.warning("Unable to update battery for %s: %s", self.mac, error)

    async def _maybe_auto_unlock_low_battery(self) -> None:
        """Unlock the lock automatically when battery is critically low."""
        if self.battery_level is None:
            return

        if not self.auto_unlock_low_battery:
            self._auto_unlock_triggered = False
            return

        if self.battery_level > self.auto_unlock_low_battery_threshold:
            self._auto_unlock_triggered = False
            return

        if self._auto_unlock_triggered:
            return

        if self._lock is not None and not self._lock.is_locked:
            self._auto_unlock_triggered = True
            return

        _LOGGER.warning(
            "Battery level (%s%%) is at or below %s%%, attempting automatic unlock",
            self.battery_level,
            self.auto_unlock_low_battery_threshold,
        )
        self._auto_unlock_triggered = True
        await self.locker("unlock")
