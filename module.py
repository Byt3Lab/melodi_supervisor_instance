from __future__ import annotations

import asyncio
from core.module import ApplicationModule, Perm
from modules.melodi_supervisor_instance.controllers.api import SupervisorInstanceAPIController
from modules.melodi_supervisor_instance.controllers.web import SupervisorInstanceWebController
from modules.melodi_supervisor_instance.services.agent_service import SupervisorAgentService
from modules.melodi_supervisor_instance.services.master_election import MasterProcessElector


class MelodiSupervisorInstanceModule(ApplicationModule):
    def __init__(self):
        super().__init__(name="melodi_supervisor_instance", router_name="melodi_supervisor_instance")
        self._heartbeat_task: asyncio.Task | None = None
        self._master_elector: MasterProcessElector | None = None

    permissions = [
        Perm("agent:read", description="Consulter le statut de connexion au Superviseur Central"),
        Perm("agent:manage", description="Configurer le pairage, forcer la synchronisation ou déconnecter l'instance"),
    ]

    def _get_master_elector(self) -> MasterProcessElector:
        if self._master_elector is None:
            app_root = getattr(getattr(self.app, "config", None), "PATH_DIR_RACINE", None)
            self._master_elector = MasterProcessElector(app_root=app_root)
        return self._master_elector

    async def _heartbeat_loop(self):
        backoff = 15
        elector = self._get_master_elector()
        while True:
            try:
                # Seul le processus maître local communique avec le Center (failover auto si le maître meurt)
                if not elector.try_acquire():
                    await asyncio.sleep(10)
                    continue

                svc = SupervisorAgentService(self)
                # Auto-enrôlement automatique si configuré par env et pas encore pairé
                await svc.auto_enroll_if_configured()

                res = await svc.send_heartbeat()
                if res is not None:
                    raw_interval = res.get("heartbeat_interval_sec")
                    backoff = max(5, min(300, int(raw_interval))) if raw_interval else 15
                else:
                    backoff = min(120, backoff * 2)
            except asyncio.CancelledError:
                break
            except Exception:
                backoff = min(120, backoff * 2)
            await asyncio.sleep(backoff)

    async def _start_heartbeat(self):
        self._get_master_elector().try_acquire()
        if self._heartbeat_task is None or self._heartbeat_task.done():
            self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())

    async def _stop_heartbeat(self):
        if self._heartbeat_task and not self._heartbeat_task.done():
            self._heartbeat_task.cancel()
            try:
                await self._heartbeat_task
            except asyncio.CancelledError:
                pass
        if self._master_elector is not None:
            self._master_elector.release()

    async def load(self):
        # 1. Appliquer automatiquement le mode 'managed' si déjà pairé en DB
        svc = SupervisorAgentService(self)
        await svc.apply_supervision_mode_from_db()

        # 2. Boucle heartbeat démarrée au serving et arrêtée proprement à after_serving
        if self.app and getattr(self.app, "server", None):
            self.app.server.before_serving(self._start_heartbeat)
            self.app.server.after_serving(self._stop_heartbeat)

        # 3. Routes API
        for router in (self.api_router, self.api_admin_router):
            router.add_route("/status", SupervisorInstanceAPIController.status_api, methods=["GET"])
            router.add_route("/pair", SupervisorInstanceAPIController.pair_api, methods=["POST"])
            router.add_route("/sync", SupervisorInstanceAPIController.sync_now_api, methods=["POST"])
            router.add_route("/disconnect", SupervisorInstanceAPIController.disconnect_api, methods=["POST"])

        # 4. Web SPA Shell
        self.admin_router.add_route("/", SupervisorInstanceWebController.index, methods=["GET"])

        # 5. Navigation
        self.register_navigation(
            id="melodi_supervisor_instance_root",
            label="Supervisor Instance",
            icon="name=shield&fill=white",
            url="/admin/melodi_supervisor_instance/",
            priority=49,
            required_permission="melodi_supervisor_instance.agent:read",
        )


module = MelodiSupervisorInstanceModule()
