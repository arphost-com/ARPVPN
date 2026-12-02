import os
from logging import info, warning, error

import yaml

from arpvpn.common.models.user import users
from arpvpn.common.models.tenant import tenants, invitations
from arpvpn.common.properties import global_properties
from arpvpn.common.utils.logs import log_exception
from arpvpn.common.utils.system import try_makedir
from arpvpn.core.config.logger import config as logger_config
from arpvpn.core.config.traffic import config as traffic_config
from arpvpn.core.config.web import config as web_config
from arpvpn.core.config.wireguard import config as wireguard_config
from arpvpn.web.static.assets.resources import APP_NAME


class ConfigManager:

    CONFIG_FILENAME = f"{APP_NAME.lower()}.yaml"

    def __init__(self):
        self.config_filepath = None

    def load(self):
        try:
            self.config_filepath = global_properties.join_workdir(self.CONFIG_FILENAME)
            self.__load_config__()
            self.save(apply=False)
            from arpvpn.core.managers.tenancy import tenancy_manager
            tenancy_manager.initialize(
                legacy_users=users,
                legacy_interfaces=wireguard_config.interfaces,
                web_config=web_config,
                wireguard_config=wireguard_config,
            )
        except Exception as e:
            log_exception(e, is_fatal=True)
            exit(1)

    @staticmethod
    def load_defaults():
        logger_config.load_defaults()
        web_config.load_defaults()
        wireguard_config.load_defaults()
        traffic_config.load_defaults()

    def __load_config__(self):
        info(f"Restoring configuration from {self.config_filepath}...")
        if not os.path.exists(self.config_filepath):
            warning(f"Unable to restore configuration file {self.config_filepath}: not found.")
            info("Using default configuration...")
            return
        with open(self.config_filepath, "r") as file:
            config = list(yaml.safe_load_all(file))[0]
        if "logger" in config:
            logger_config.load(config["logger"])
            logger_config.apply()
        if "web" in config:
            web_config.load(config["web"])
            web_config.apply()
        self.__load_encrypted_store__(
            web_config.credentials_file,
            web_config.secret_key,
            users,
            label="credentials",
        )
        self.__load_encrypted_store__(
            web_config.tenants_file,
            web_config.secret_key,
            tenants,
            label="tenants",
        )
        self.__load_encrypted_store__(
            web_config.invitations_file,
            web_config.secret_key,
            invitations,
            label="invitations",
        )
        if "wireguard" in config:
            wireguard_config.load(config["wireguard"])
            wireguard_config.apply()
        if "traffic" in config:
            traffic_config.load(config["traffic"])
            traffic_config.apply()
        info("Configuration restored!")

    def save(self, apply: bool = True):
        info("Saving configuration...")
        config = {
            "logger": logger_config,
            "web": web_config,
            "wireguard": wireguard_config,
            "traffic": traffic_config,
        }
        try_makedir(os.path.dirname(self.config_filepath))
        # The configuration holds private keys and the session secret, so keep it
        # readable by the application user only.
        fd = os.open(self.config_filepath, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as file:
            os.fchmod(fd, 0o600)
            yaml.safe_dump(config, file)
        info("Configuration saved!")
        if not apply:
            return
        logger_config.apply()
        wireguard_config.apply()
        web_config.apply()
        traffic_config.apply()
        self.save_identity_state()

    def reload_from_disk(self):
        self.__load_config__()
        try:
            from arpvpn.core.managers.tenancy import tenancy_manager
        except ModuleNotFoundError:
            return
        tenancy_manager.initialize(
            legacy_users=users,
            legacy_interfaces=wireguard_config.interfaces,
            web_config=web_config,
            wireguard_config=wireguard_config,
        )

    def save_wireguard_interfaces(self, changed_interfaces):
        """Persist WireGuard changes and reapply only the affected interfaces."""
        unique_interfaces = []
        seen_uuids = set()
        for iface in changed_interfaces:
            if iface is None or iface.uuid in seen_uuids:
                continue
            seen_uuids.add(iface.uuid)
            unique_interfaces.append(iface)

        self.save(apply=False)
        for iface in unique_interfaces:
            was_up = iface.is_up
            if was_up:
                iface.down()
            iface.save()
            if was_up:
                iface.up()

    @staticmethod
    def save_credentials():
        users.save(web_config.credentials_file, web_config.secret_key)

    @staticmethod
    def save_identity_state():
        ConfigManager.__save_encrypted_store__(users, web_config.credentials_file)
        ConfigManager.__save_encrypted_store__(tenants, web_config.tenants_file)
        ConfigManager.__save_encrypted_store__(invitations, web_config.invitations_file)
        try:
            from arpvpn.core.managers.tenancy import tenancy_manager
            tenancy_manager.sync_identity_state(users, tenants, invitations)
        except Exception as exc:
            warning("Unable to sync tenancy mirror: %s", exc)

    @staticmethod
    def __save_encrypted_store__(store, path: str):
        if len(store) < 1:
            if os.path.exists(path):
                os.remove(path)
            return
        store.save(path, web_config.secret_key)

    @staticmethod
    def __load_encrypted_store__(path: str, encryption_key: str, store, label: str):
        if not os.path.exists(path) or os.path.getsize(path) < 1:
            store.clear()
            return
        try:
            loaded_store = type(store).load(path, encryption_key)
            store.set_contents(loaded_store)
        except Exception:
            error(f"Invalid {label} file detected: {path}")
            warning(
                "Unable to decrypt %s; continuing with an empty %s store so a fresh password can be created.",
                path,
                label,
            )
            store.clear()


config_manager = ConfigManager()
