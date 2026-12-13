package dev.villanidev.vulnctl.command;

import java.util.concurrent.Callable;

import dev.villanidev.vulnctl.service.DatabaseService;
import dev.villanidev.vulnctl.service.TeamsService;
import jakarta.inject.Inject;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;

@Command(name = "notify", description = "Notifica itens pendentes (com links dos tickets) no Microsoft Teams e marca como notificados.")
public class NotifyCommand implements Callable<Integer> {

    @Inject
    TeamsService teams;

    @Inject
    DatabaseService db;

    @Mixin
    CommonOptions opts;

    @Override
    public Integer call() {
        db.init();
        int notified = teams.notifyPending(opts.dryRun);
        System.out.println("notify: " + notified + " item(ns) notificado(s)");
        return 0;
    }
}
