import asyncio
import traceback
from modules.firewall.models import Action, FirewallSettings, Rule
from modules.firewall.nftables import FiregexTables
from utils.sqlite import SQLite

nft = FiregexTables()

#: How often the kernel is asked whether the firewall is still there. The services
#: module asks the same of its own table, for the same reason: `nft flush ruleset` —
#: the first line of a Debian `/etc/nftables.conf` — takes this with it, and a
#: default-deny firewall silently became no firewall at all.
TABLE_WATCH = 3.0

class FirewallManager:
    def __init__(self, db:SQLite):
        self.db = db
        self.lock = asyncio.Lock()
        self._watch: asyncio.Task | None = None

    async def close(self):
        self.stop_watching()
        async with self.lock:
            nft.reset()
    
    async def init(self):
        # Straight to the firewall as configured. An empty one that accepts everything
        # used to be installed first, which opened the host in between — on an instance
        # keeping its rules across a restart (`keep_rules`), for no reason at all.
        await self.reload()
        if self._watch is None or self._watch.done():
            self._watch = asyncio.create_task(self._watch_table())

    async def _watch_table(self):
        while True:
            await asyncio.sleep(TABLE_WATCH)
            try:
                if self.enabled and not nft.intact():
                    print("[error] [firewall] the firewall's nftables tables were removed "
                          "by something else; putting them back", flush=True)
                    await self.reload()
            except Exception:
                traceback.print_exc()

    def stop_watching(self) -> None:
        if self._watch is not None:
            self._watch.cancel()
            self._watch = None

    async def reload(self):
        async with self.lock:
            if self.enabled:
                nft.set(
                    map(Rule.from_dict, self.db.query('SELECT * FROM rules WHERE active = 1 ORDER BY rule_id;')),
                    policy=self.policy,
                    opt=self.settings
                )
            else:
                nft.reset()
    
    def _flag(self, name: str, default: bool = False) -> bool:
        return self.db.get(name, "1" if default else "0") == "1"

    def _set_flag(self, name: str, value: bool) -> None:
        self.db.put(name, "1" if value else "0")

    @property
    def settings(self) -> FirewallSettings:
        # All of them on until somebody turns them off, but for keeping the rules.
        return FirewallSettings(**{
            name: self._flag(name, default=name != "keep_rules")
            for name in FirewallSettings.model_fields
        })

    @settings.setter
    def settings(self, value: FirewallSettings):
        for name, on in value.model_dump().items():
            self._set_flag(name, on)

    @property
    def keep_rules(self) -> bool:
        return self._flag("keep_rules")

    @property
    def policy(self) -> str:
        return self.db.get("POLICY", Action.ACCEPT.value)

    @policy.setter
    def policy(self, value: str):
        self.db.put("POLICY", value)

    @property
    def enabled(self) -> bool:
        return self._flag("ENABLED")

    @enabled.setter
    def enabled(self, value: bool):
        self._set_flag("ENABLED", value)
