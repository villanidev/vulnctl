package dev.villanidev.vulnctl.command;

import java.util.concurrent.Callable;

import dev.villanidev.vulnctl.service.DatabaseService;
import dev.villanidev.vulnctl.service.OpsLevelService;
import dev.villanidev.vulnctl.service.SysdigService;
import dev.villanidev.vulnctl.service.TeamsService;
import dev.villanidev.vulnctl.service.TicketService;
import io.quarkus.logging.Log;
import jakarta.inject.Inject;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;

@Command(name = "run", description = "Executa fetch → opslevel → tickets → notify numa única JVM (sem pull/push do registry).")
public class RunAllCommand implements Callable<Integer> {

    @Inject
    SysdigService sysdig;

    @Inject
    OpsLevelService opsLevel;

    @Inject
    TicketService tickets;

    @Inject
    TeamsService teams;

    @Inject
    DatabaseService db;

    @Mixin
    CommonOptions opts;

    @Override
    public Integer call() {
        db.init();
        int fetched = sysdig.fetchAndUpsert(opts.dryRun, null, null);
        System.out.println("run/fetch: " + (opts.dryRun ? "novos detectados: " : "novos gravados: ") + fetched);
        opsLevel.resolvePendingOwners(opts.dryRun, null);
        int ticketsExit = tickets.createOrReconcile(opts.dryRun, null);
        if (ticketsExit != 0) {
            Log.warn("run: falha em tickets — notify não será executado");
            return ticketsExit;
        }
        int notified = teams.notifyPending(opts.dryRun);
        System.out.println("run/notify: " + notified + " item(ns) notificado(s)");
        return 0;
    }
}
