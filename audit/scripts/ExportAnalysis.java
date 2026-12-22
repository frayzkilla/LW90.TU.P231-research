import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class ExportAnalysis extends HeadlessScript {
    @Override
    public void run() throws Exception {
        Path directory = Paths.get(getScriptArgs()[0], currentProgram.getName());
        AddressSetView executable = getScriptArgs().length > 1 && getScriptArgs()[1].equals("exec-only")
            ? currentProgram.getMemory().getExecuteSet() : null;
        Files.createDirectories(directory);
        Files.deleteIfExists(directory.resolve("counts.tsv"));
        if (analysisTimeoutOccurred() && getScriptArgs().length > 2 &&
                getScriptArgs()[2].equals("reject-timeout")) {
            throw new IllegalStateException("Ghidra analysis timed out before export");
        }
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleSyntaxTree(false);
        try {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException(decompiler.getLastMessage());
            }
            int instructions = 0;
            int completed = 0;
            int unavailable = 0;
            try (BufferedWriter output = writer(directory, "disassembly.asm")) {
                for (Instruction instruction : currentProgram.getListing().getInstructions(true)) {
                    if (executable != null && !executable.contains(instruction.getAddress())) {
                        continue;
                    }
                    if ((instructions & 4095) == 0) {
                        monitor.checkCancelled();
                    }
                    output.write(instruction.getAddress() + "  " + instruction + "\n");
                    instructions++;
                }
            }
            try (BufferedWriter output = writer(directory, "decompiled.c");
                 BufferedWriter index = writer(directory, "functions.tsv")) {
                output.write("/* Ghidra decompiler output. C-like pseudocode. */\n");
                index.write("address\tname\tstatus\n");
                for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
                    monitor.checkCancelled();
                    String address = function.getEntryPoint().toString();
                    String name = function.getName(true);
                    String status;
                    if (executable != null && !executable.contains(function.getEntryPoint())) {
                        status = "outside-executable-memory";
                    }
                    else if (function.isThunk()) {
                        status = "thunk";
                        output.write("\n/* " + address + " " + name + " -> " +
                            function.getThunkedFunction(false).getName(true) + " */\n");
                    }
                    else {
                        DecompileResults result = decompiler.decompileFunction(function, 20, monitor);
                        if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                            status = "decompiled";
                            output.write("\n/* " + address + " " + name + " */\n");
                            output.write(result.getDecompiledFunction().getC());
                            completed++;
                        }
                        else {
                            status = "unavailable";
                            output.write("\n/* " + address + " " + name + ": " +
                                String.valueOf(result.getErrorMessage()).replace("*/", "* /") + " */\n");
                            unavailable++;
                        }
                    }
                    index.write(address + "\t" + name + "\t" + status + "\n");
                }
            }
            try (BufferedWriter output = writer(directory, "counts.tsv")) {
                output.write("instructions\tdecompiled\tunavailable\n");
                output.write(instructions + "\t" + completed + "\t" + unavailable + "\n");
            }
            println("Exported " + currentProgram.getName() + ": " + instructions +
                " instructions, " + completed + " decompiled functions, " + unavailable + " unavailable");
        }
        finally {
            decompiler.dispose();
        }
    }

    private BufferedWriter writer(Path directory, String name) throws Exception {
        return Files.newBufferedWriter(directory.resolve(name), StandardCharsets.UTF_8);
    }
}
