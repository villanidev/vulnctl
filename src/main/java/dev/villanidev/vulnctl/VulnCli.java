package dev.villanidev.vulnctl;

import dev.villanidev.vulnctl.command.FetchCommand;
import dev.villanidev.vulnctl.command.NotifyCommand;
import dev.villanidev.vulnctl.command.OpsLevelCommand;
import dev.villanidev.vulnctl.command.PullDbCommand;
import dev.villanidev.vulnctl.command.PushDbCommand;
import dev.villanidev.vulnctl.command.RunAllCommand;
import dev.villanidev.vulnctl.command.TicketsCommand;
import io.quarkus.runtime.Quarkus;
import io.quarkus.runtime.annotations.QuarkusMain;
import picocli.CommandLine;
import picocli.CommandLine.Command;

@QuarkusMain
@Command(name = "vulnctl", mixinStandardHelpOptions = true, version = "1.0.0",
        description = "Pipeline de vulnerabilidades: Sysdig → OpsLevel → Jira → Teams.",
        subcommands = {
                PullDbCommand.class,
                FetchCommand.class,
                OpsLevelCommand.class,
                TicketsCommand.class,
                NotifyCommand.class,
                PushDbCommand.class,
                RunAllCommand.class
        })
public class VulnCli implements Runnable {

    @Override
    public void run() {
        new CommandLine(this).usage(System.err);
    }

    public static void main(String[] args) {
        Quarkus.run(VulnCli.class, args);
    }
}
