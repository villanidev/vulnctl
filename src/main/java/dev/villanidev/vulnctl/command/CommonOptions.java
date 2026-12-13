package dev.villanidev.vulnctl.command;

import picocli.CommandLine.Option;

public class CommonOptions {

    @Option(names = {"--dry-run"},
            description = "Executa sem gravar no SQLite nem chamar APIs de escrita")
    public boolean dryRun;

    @Option(names = {"-v", "--verbose"}, description = "Log detalhado")
    public boolean verbose;
}
