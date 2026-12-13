package dev.villanidev.vulnctl.command;

import java.nio.file.Path;
import java.util.concurrent.Callable;

import org.eclipse.microprofile.config.inject.ConfigProperty;

import dev.villanidev.vulnctl.service.PackageRegistryService;
import jakarta.inject.Inject;
import picocli.CommandLine.Command;

@Command(name = "pull-db", description = "Baixa o SQLite mais recente do Generic Package Registry (no-op se ainda não existe).")
public class PullDbCommand implements Callable<Integer> {

    @Inject
    PackageRegistryService registry;

    @ConfigProperty(name = "app.db-path", defaultValue = "findings.db")
    String dbPath;

    @Override
    public Integer call() {
        boolean pulled = registry.pull(Path.of(dbPath));
        System.out.println(pulled
                ? "findings.db atualizado a partir do registry."
                : "Nenhum DB no registry — iniciando vazio (schema criado no próximo comando).");
        return 0;
    }
}
