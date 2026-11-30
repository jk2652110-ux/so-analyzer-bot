// Ghidra headless script: saare functions ka decompiled C dump
// Output path env var GHIDRA_OUT se aata hai (default: decompiled.c)
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

public class ExportDecompiledC extends GhidraScript {

	@Override
	public void run() throws Exception {
		String outPath = System.getenv("GHIDRA_OUT");
		if (outPath == null || outPath.isEmpty()) {
			outPath = "decompiled.c";
		}

		DecompInterface decompiler = new DecompInterface();
		try {
			decompiler.toggleCCode(true);
			if (!decompiler.openProgram(currentProgram)) {
				throw new RuntimeException("Decompiler open fail for " + currentProgram.getName());
			}

			int ok = 0;
			int failed = 0;

			try (PrintWriter out = new PrintWriter(
					new OutputStreamWriter(new FileOutputStream(outPath), StandardCharsets.UTF_8))) {

				out.println("// Decompiled with Ghidra (headless) — " + currentProgram.getName());
				out.println("// " + currentProgram.getExecutablePath());
				out.println();

				FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
				while (it.hasNext() && !monitor.isCancelled()) {
					Function f = it.next();
					String addr = "0x" + Long.toHexString(f.getEntryPoint().getOffset()).toUpperCase();

					out.println("// ===== " + f.getName() + " @ " + addr + " =====");

					DecompileResults res = decompiler.decompileFunction(f, 30, monitor);
					if (res.decompileCompleted() && res.getDecompiledFunction() != null) {
						out.println(res.getDecompiledFunction().getC());
						ok++;
					}
					else {
						out.println("// <decompile failed: " + res.getErrorMessage() + ">");
						failed++;
					}
					out.println();
				}
			}
			println("Decompiled " + ok + " functions (" + failed + " failed) -> " + outPath);
		}
		finally {
			decompiler.dispose();
		}
	}
}
