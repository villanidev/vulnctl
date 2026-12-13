package dev.villanidev.vulnctl.command;

import java.util.concurrent.Callable;

import dev.villanidev.vulnctl.service.DatabaseService;
import dev.villanidev.vulnctl.service.TicketService;
import jakarta.inject.Inject;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;

@Command(name = "tickets", description = "Cria (ou reaproveita) tickets no Jira por CVE, transiciona para pré-triagem e grava o estado.")
public class TicketsCommand implements Callable<Integer> {

    @Inject
    TicketService tickets;

    @Inject
    DatabaseService db;

    @Mixin
    CommonOptions opts;

    @Option(names = {"--max-groups"}, description = "Limita o número de grupos processados nesta execução (0 = sem limite)")
    Integer maxGroups;

    @Override
    public Integer call() {
        db.init();
        int exit = tickets.createOrReconcile(opts.dryRun, maxGroups);
        System.out.println(exit == 0 ? "tickets: grupos processados com sucesso"
                : "tickets: falha em um ou mais grupos (verifique o log)");
        return exit;
    }
}
