// Export the PE entry point, imports, and a bounded set of statically identified calls.
// @category Windows File Review

import com.google.gson.GsonBuilder;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.app.util.bin.FileBytesProvider;
import ghidra.app.util.bin.format.pe.DataDirectory;
import ghidra.app.util.bin.format.pe.ImportDataDirectory;
import ghidra.app.util.bin.format.pe.ImportInfo;
import ghidra.app.util.bin.format.pe.NTHeader;
import ghidra.app.util.bin.format.pe.OptionalHeader;
import ghidra.app.util.bin.format.pe.PortableExecutable;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

public class ExportHelloEvidence extends HeadlessScript {
    private static final int MAX_ITEMS = 160;
    private static final int MAX_CALL_DEPTH = 4;
    private static final int MAX_FUNCTIONS = 24;
    private static final int MAX_REFS_PER_TARGET = 96;
    private static final long IMPORT_SEARCH_BUDGET = 1_500_000_000L;
    private static final long FOCUSED_BUDGET = 4_000_000_000L;
    private static final int CODE_WINDOW_BYTES = 4096;
    private record PeImport(String library, String name) {}
    private record CallNode(Function function, int depth) {}
    private record CodeNode(Address address, int depth) {}
    private record ImportCall(String api, String caller, String address) {}
    private record ImportCallSearch(Set<ImportCall> sites, boolean limited) {}

    @Override
    protected void run() throws Exception {
        String[] arguments = getScriptArgs();
        if (arguments.length < 1 || arguments.length > 3) {
            throw new IllegalArgumentException("Provide an output JSON path and optional monitored imports.");
        }
        boolean focused = arguments.length == 3 && "focused".equals(arguments[2]);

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
        int focusedFunctions = focused && entryAddress != null ? analyzeFromEntry(entryAddress) : 0;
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
        if (focused) {
            evidence.put("focused_functions", focusedFunctions);
        } else {
            evidence.put("analysis_timed_out", analysisTimeoutOccurred());
        }
        if (focus != null) {
            evidence.put("external_calls", readExternalCalls(focus));
        }
        if (arguments.length >= 2) {
            Set<String> monitored = new HashSet<>(List.of(arguments[1].split(":")));
            ImportCallSearch search = readImportCallSites(monitored);
            evidence.put("import_call_sites", search.sites());
            evidence.put("import_call_search_limited", search.limited());
        }

        Path output = Path.of(arguments[0]).toAbsolutePath();
        String json = new GsonBuilder().setPrettyPrinting().serializeNulls().create().toJson(evidence);
        Files.writeString(output, json + System.lineSeparator());
        println("Wrote evidence to " + output);
    }

    private int analyzeFromEntry(Address entry) throws Exception {
        ArrayDeque<CodeNode> pending = new ArrayDeque<>();
        Set<Address> scheduled = new HashSet<>();
        pending.add(new CodeNode(entry, 1));
        scheduled.add(entry);
        long deadline = System.nanoTime() + FOCUSED_BUDGET;
        int analyzed = 0;
        while (!pending.isEmpty() && System.nanoTime() < deadline) {
            monitor.checkCancelled();
            CodeNode node = pending.remove();
            Address start = node.address();
            MemoryBlock block = currentProgram.getMemory().getBlock(start);
            if (block == null || !block.isExecute() || !block.isInitialized()) {
                continue;
            }
            Address end = start.addNoWrap(Math.min(CODE_WINDOW_BYTES - 1, block.getEnd().subtract(start)));
            AddressSet window = new AddressSet(start, end);
            new DisassembleCommand(start, window, true).applyTo(currentProgram, monitor);
            Function function = getFunctionAt(start);
            if (function == null && getInstructionAt(start) != null && getFunctionContaining(start) == null) {
                function = createFunction(start, null);
            }
            if (function == null) {
                continue;
            }
            analyzed++;
            if (node.depth() >= MAX_CALL_DEPTH) {
                continue;
            }
            var instructions = currentProgram.getListing().getInstructions(function.getBody().intersect(window), true);
            while (instructions.hasNext() && scheduled.size() < MAX_FUNCTIONS && System.nanoTime() < deadline) {
                Instruction instruction = instructions.next();
                if (!instruction.getFlowType().isCall() && !instruction.getFlowType().isJump()) {
                    continue;
                }
                for (Address destination : instruction.getFlows()) {
                    if (scheduled.size() < MAX_FUNCTIONS && !function.getBody().contains(destination)
                            && scheduled.add(destination)) {
                        pending.add(new CodeNode(destination, node.depth() + 1));
                    }
                }
            }
        }
        return analyzed;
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

    private Set<String> readExternalCalls(Function focus) throws Exception {
        Set<String> externalCalls = new TreeSet<>();
        Set<Address> visited = new HashSet<>();
        ArrayDeque<CallNode> queue = new ArrayDeque<>();
        queue.add(new CallNode(focus, 1));
        visited.add(focus.getEntryPoint());
        while (!queue.isEmpty()) {
            monitor.checkCancelled();
            CallNode node = queue.remove();
            List<Function> callees = node.function().getCalledFunctions(monitor).stream()
                .sorted(Comparator.comparing(Function::getEntryPoint)).limit(MAX_ITEMS).toList();
            for (Function callee : callees) {
                Function target = callee.isThunk() ? callee.getThunkedFunction(true) : callee;
                if (target == null) {
                    continue;
                }
                if (target.isExternal()) {
                    externalCalls.add(target.getName());
                    if (externalCalls.size() >= MAX_ITEMS) {
                        return externalCalls;
                    }
                } else if (node.depth() < MAX_CALL_DEPTH && visited.size() < MAX_FUNCTIONS
                        && visited.add(target.getEntryPoint())) {
                    queue.add(new CallNode(target, node.depth() + 1));
                }
            }
        }
        return externalCalls;
    }

    private ImportCallSearch readImportCallSites(Set<String> monitored) throws Exception {
        long deadline = System.nanoTime() + IMPORT_SEARCH_BUDGET;
        Set<ImportCall> sites = new LinkedHashSet<>();
        boolean limited = false;
        var functions = currentProgram.getFunctionManager();
        var references = currentProgram.getReferenceManager();
        var listing = currentProgram.getListing();
        for (Function imported : functions.getExternalFunctions()) {
            monitor.checkCancelled();
            if (System.nanoTime() >= deadline) {
                return new ImportCallSearch(sites, true);
            }
            String api = imported.getName().toLowerCase(Locale.ROOT);
            if (!monitored.contains(api)) {
                continue;
            }
            Set<Address> targets = new LinkedHashSet<>();
            targets.add(imported.getEntryPoint());
            Address[] thunks = imported.getFunctionThunkAddresses(true);
            if (thunks != null) {
                for (Address address : thunks) {
                    targets.add(address);
                }
            }
            ReferenceIterator toExternal = references.getReferencesTo(imported.getEntryPoint());
            for (int count = 0; count < MAX_REFS_PER_TARGET && toExternal.hasNext(); count++) {
                Address from = toExternal.next().getFromAddress();
                Data data = listing.getDefinedDataAt(from);
                if (data != null && data.isPointer()) {
                    targets.add(from);
                }
            }
            limited |= toExternal.hasNext();
            for (Address target : targets) {
                Data data = listing.getDefinedDataAt(target);
                boolean pointer = data != null && data.isPointer();
                ReferenceIterator inbound = references.getReferencesTo(target);
                for (int count = 0; count < MAX_REFS_PER_TARGET && inbound.hasNext(); count++) {
                    monitor.checkCancelled();
                    if (System.nanoTime() >= deadline || sites.size() >= MAX_ITEMS) {
                        return new ImportCallSearch(sites, true);
                    }
                    Reference reference = inbound.next();
                    Address from = reference.getFromAddress();
                    Instruction instruction = listing.getInstructionAt(from);
                    if (instruction == null || !instruction.getFlowType().isCall()) {
                        continue;
                    }
                    if (!reference.getReferenceType().isCall() && !(pointer && instruction.getFlowType().isComputed()
                            && reference.getReferenceType().isRead())) {
                        continue;
                    }
                    Function caller = functions.getFunctionContaining(from);
                    if (caller != null && !caller.isThunk()) {
                        sites.add(new ImportCall(api, "0x" + caller.getEntryPoint(), "0x" + from));
                    }
                }
                limited |= inbound.hasNext();
            }
        }
        return new ImportCallSearch(sites, limited);
    }

}
