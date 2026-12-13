package dev.villanidev.vulnctl.command;

import java.util.concurrent.Callable;

import dev.villanidev.vulnctl.service.DatabaseService;
import dev.villanidev.vulnctl.service.OpsLevelService;
import jakarta.inject.Inject;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;

@Command(name = "opslevel", description = "Resolve o owner de cada imagem pendente via OpsLevel (GraphQL) e grava no SQLite.")
public class OpsLevelCommand implements Callable<Integer> {

    @Inject
    OpsLevelService opsLevel;

    @Inject
    DatabaseService db;

    @Mixin
    CommonOptions opts;

    @Option(names = {"--alias-mode"}, description = "Derivação do alias: path ou name (default: config OPSLEVEL_ALIAS_MODE)")
    String aliasMode;

    @Override
    public Integer call() {
        db.init();
        int resolved = opsLevel.resolvePendingOwners(opts.dryRun, aliasMode);
        System.out.println("opslevel: " + (opts.dryRun ? "aliases que seriam consultados ok" : resolved + " finding(s) com owner"));
        return 0;
    }
}
