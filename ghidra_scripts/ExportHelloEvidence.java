// Export the PE entry point, declared imports, and evidence from one function.
// @category Windows File Review

import com.google.gson.GsonBuilder;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.bin.FileBytesProvider;
import ghidra.app.util.bin.format.pe.DataDirectory;
import ghidra.app.util.bin.format.pe.ImportDataDirectory;
import ghidra.app.util.bin.format.pe.ImportInfo;
import ghidra.app.util.bin.format.pe.NTHeader;
import ghidra.app.util.bin.format.pe.OptionalHeader;
import ghidra.app.util.bin.format.pe.PortableExecutable;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

public class ExportHelloEvidence extends GhidraScript {
    private static final int MAX_ITEMS = 160;
    private record PeImport(String library, String name) {}

    @Override
    protected void run() throws Exception {
        String[] arguments = getScriptArgs();
        if (arguments.length != 1) {
            throw new IllegalArgumentException("Provide one argument: the output JSON path.");
        }

        // Read the Windows PE headers and import table from the original file bytes.
        List<FileBytes> originalFiles = currentProgram.getMemory().getAllFileBytes();
        if (originalFiles.size() != 1) {
            throw new IllegalStateException("Expected one original PE file in the project.");
        }
        long entryRva;
        List<PeImport> imports;
        try (FileBytesProvider bytes = new FileBytesProvider(originalFiles.get(0))) {
            PortableExecutable pe = new PortableExecutable(
                bytes, PortableExecutable.SectionLayout.FILE, true, false);
            NTHeader ntHeader = pe.getNTHeader();
            OptionalHeader header = ntHeader == null ? null : ntHeader.getOptionalHeader();
            if (header == null) {
                throw new IllegalArgumentException("The file has no readable PE optional header.");
            }
            entryRva = header.getAddressOfEntryPoint();
            imports = readImports(header);
        }

        Address entryAddress = entryRva == 0 ? null : currentProgram.getImageBase().addNoWrap(entryRva);
        Function entryFunction = entryAddress == null ? null : getFunctionContaining(entryAddress);
        Map<String, Object> entryPoint = null;
        if (entryAddress != null) {
            entryPoint = new LinkedHashMap<>();
            entryPoint.put("address", "0x" + entryAddress);
            entryPoint.put("rva", "0x" + Long.toHexString(entryRva));
            entryPoint.put("function", entryFunction == null ? null : entryFunction.getName());
        }

        // Prefer main for the teaching sample, or inspect the entry function when main is unnamed.
        List<Function> candidates = getGlobalFunctions("main");
        Function focus = candidates.size() == 1 ? candidates.get(0) : entryFunction;
        String focusBasis = candidates.size() == 1 ? "main" : focus != null ? "entry_point" : null;
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("entry_point", entryPoint);
        evidence.put("imports", imports);
        evidence.put("focus_basis", focusBasis);
        evidence.put("function", focus == null ? null : focus.getName());
        evidence.put("address", focus == null ? null : "0x" + focus.getEntryPoint());
        evidence.put("calls", focus == null ? List.of() : readCalls(focus));
        evidence.put("strings", focus == null ? List.of() : readStrings(focus));

        Path output = Path.of(arguments[0]).toAbsolutePath();
        String json = new GsonBuilder().setPrettyPrinting().serializeNulls().create().toJson(evidence);
        Files.writeString(output, json + System.lineSeparator());
        println("Wrote evidence to " + output);
    }

    private List<PeImport> readImports(OptionalHeader header) throws Exception {
        int importIndex = OptionalHeader.IMAGE_DIRECTORY_ENTRY_IMPORT;
        DataDirectory[] directories = header.getDataDirectories();
        if (directories == null || directories.length <= importIndex || directories[importIndex] == null) {
            return List.of();
        }
        ImportDataDirectory importDirectory = (ImportDataDirectory) directories[importIndex];
        if (importDirectory.getVirtualAddress() == 0) {
            return List.of();
        }
        if (!importDirectory.hasParsedCorrectly()) {
            throw new IllegalArgumentException("Ghidra could not read the PE import directory.");
        }

        Set<PeImport> imports = new TreeSet<>(
            Comparator.comparing(PeImport::library).thenComparing(PeImport::name));
        for (ImportInfo item : importDirectory.getImports()) {
            monitor.checkCancelled();
            if (imports.size() >= MAX_ITEMS) {
                break;
            }
            imports.add(new PeImport(item.getDLL(), item.getName()));
        }
        return List.copyOf(imports);
    }

    private Set<String> readCalls(Function function) {
        Set<String> calls = new TreeSet<>();
        for (Function callee : function.getCalledFunctions(monitor)) {
            if (calls.size() >= MAX_ITEMS) {
                break;
            }
            calls.add(callee.getName());
        }
        return calls;
    }

    private Set<String> readStrings(Function function) throws Exception {
        Set<String> strings = new TreeSet<>();
        Listing listing = currentProgram.getListing();
        InstructionIterator instructions = listing.getInstructions(function.getBody(), true);
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            for (Reference reference : instruction.getReferencesFrom()) {
                Data data = listing.getDefinedDataAt(reference.getToAddress());
                if (data != null && data.getValue() instanceof String text) {
                    strings.add(text.substring(0, Math.min(180, text.length())));
                    if (strings.size() >= 30) {
                        return strings;
                    }
                }
            }
        }

        return strings;
    }
}
