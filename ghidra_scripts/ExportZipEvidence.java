// Export each staged ZIP member to its own report in a single headless session.
// @category Windows File Review

import ghidra.app.util.headless.HeadlessScript;

import java.nio.file.Files;
import java.nio.file.Path;

public class ExportZipEvidence extends HeadlessScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) {
            throw new IllegalArgumentException("Provide a report directory and monitored imports.");
        }
        String name = currentProgram.getName();
        if (!name.matches("member-[0-9]{4}\\.exe")) {
            throw new IllegalArgumentException("Unexpected staged program name.");
        }
        Path report = Path.of(args[0]).toAbsolutePath().resolve(name + ".json");
        if (analysisTimeoutOccurred()) {
            Files.writeString(report, "{\"analysis_timed_out\":true}\n");
            return;
        }
        runScript("ExportHelloEvidence.java", new String[] {report.toString(), args[1]});
    }
}
