package dev.villanidev.vulnctl.command;

import java.nio.file.Path;
import java.util.concurrent.Callable;

import org.eclipse.microprofile.config.inject.ConfigProperty;

import dev.villanidev.vulnctl.service.PackageRegistryService;
import jakarta.inject.Inject;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

@Command(name = "push-db", description = "Envia o SQLite ao Generic Package Registry (default: versão = CI_PIPELINE_ID).")
public class PushDbCommand implements Callable<Integer> {

    @Inject
    PackageRegistryService registry;

    @ConfigProperty(name = "app.db-path", defaultValue = "findings.db")
    String dbPath;

    @Option(names = {"--version"}, description = "Versão do pacote (default: CI_PIPELINE_ID, senão timestamp)")
    String version;

    @Option(names = {"--skip"}, description = "Não envia (pula o push silenciosamente — para uso local)")
    boolean skip;

    @Override
    public Integer call() {
        if (skip) {
            System.out.println("push-db: ignorado (--skip)");
            return 0;
        }
        registry.push(Path.of(dbPath), version);
        System.out.println("push-db: findings.db enviado ao registry.");
        return 0;
    }
}
