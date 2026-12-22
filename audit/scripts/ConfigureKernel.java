import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;

public class ConfigureKernel extends GhidraScript {
    @Override
    public void run() throws Exception {
        setAnalysisOption(currentProgram, "Apply Data Archives", "false");
        Address initTextEnd = symbolAddress("_einittext");
        Address textStart = symbolAddress("_text");
        Address rodataStart = symbolAddress("__start_rodata");
        Memory memory = currentProgram.getMemory();
        if (initTextEnd.compareTo(textStart) >= 0 || textStart.compareTo(rodataStart) >= 0) {
            throw new IllegalStateException("Unexpected order of the kernel layout symbols");
        }
        splitAt(memory, initTextEnd);
        splitAt(memory, textStart);
        splitAt(memory, rodataStart);
        for (MemoryBlock block : memory.getBlocks()) {
            Address start = block.getStart();
            if ((initTextEnd.compareTo(start) <= 0 && start.compareTo(textStart) < 0) ||
                    rodataStart.compareTo(start) <= 0) {
                block.setExecute(false);
            }
        }
    }

    private Address symbolAddress(String name) {
        return currentProgram.getSymbolTable()
            .getGlobalSymbols(name).stream().findFirst().map(Symbol::getAddress)
            .orElseThrow(() -> new IllegalStateException("Missing kernel symbol " + name));
    }

    private void splitAt(Memory memory, Address boundary) throws Exception {
        MemoryBlock block = memory.getBlock(boundary);
        if (block == null) {
            throw new IllegalStateException("Unmapped kernel boundary " + boundary);
        }
        if (!block.getStart().equals(boundary)) {
            memory.split(block, boundary);
        }
    }
}
