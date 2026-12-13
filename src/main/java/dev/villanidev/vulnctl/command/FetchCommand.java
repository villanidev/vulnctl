package dev.villanidev.vulnctl.command;

import java.util.concurrent.Callable;

import dev.villanidev.vulnctl.service.DatabaseService;
import dev.villanidev.vulnctl.service.SysdigService;
import jakarta.inject.Inject;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;

@Command(name = "fetch", description = "Busca vulnerabilidades (filtro server-side de severidade) no Sysdig e grava itens novos no SQLite.")
public class FetchCommand implements Callable<Integer> {

    @Inject
    SysdigService sysdig;

    @Inject
    DatabaseService db;

    @Mixin
    CommonOptions opts;

    @Option(names = {"--severities"}, defaultValue = "critical,high",
            description = "Severidades separadas por vírgula (default: ${DEFAULT-VALUE})")
    String severities;

    @Option(names = {"--page-limit"}, description = "Itens por página da API")
    Integer pageLimit;

    @Override
    public Integer call() {
        db.init();
        int inserted = sysdig.fetchAndUpsert(opts.dryRun, severities, pageLimit);
        System.out.println("fetch: " + (opts.dryRun ? "novos detectados: " : "novos gravados: ") + inserted);
        return 0;
    }
}
