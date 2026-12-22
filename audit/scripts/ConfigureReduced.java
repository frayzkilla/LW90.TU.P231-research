import ghidra.app.script.GhidraScript;

public class ConfigureReduced extends GhidraScript {
    @Override
    public void run() throws Exception {
        setAnalysisOption(currentProgram, "Apply Data Archives", "false");
        setAnalysisOption(currentProgram, "ARM Constant Reference Analyzer", "false");
        setAnalysisOption(currentProgram, "Stack", "false");
        setAnalysisOption(currentProgram, "Decompiler Switch Analysis", "false");
    }
}
