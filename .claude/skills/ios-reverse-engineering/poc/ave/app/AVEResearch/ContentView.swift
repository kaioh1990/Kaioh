import SwiftUI

private var sharedRunner: RoundRunner?

private func logCallback(_ cStr: UnsafePointer<CChar>?) {
    guard let cStr = cStr else { return }
    let line = String(cString: cStr)
    DispatchQueue.main.async {
        sharedRunner?.output += line
    }
}

class RoundRunner: ObservableObject {
    @Published var output: String = ""
    @Published var isRunning: Bool = false
    @Published var currentRoundIndex: Int = 0
    @Published var totalRounds: Int = 0
    private var roundQueue: [Int] = []

    func run(round: Int) {
        isRunning = true
        output = "Starting round \(round)...\n\n"
        sharedRunner = self

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if round == -1 {
                run_bridge_test(logCallback)
            } else {
                run_ave_round(Int32(round), logCallback)
            }
            DispatchQueue.main.async {
                self?.output += "\n--- Done ---\n"
                self?.isRunning = false
            }
        }
    }

    func forceReset() {
        isRunning = false
        output = "--- Reset ---\n"
    }

    func runAll(rounds: [Int]) {
        guard !isRunning else { return }
        isRunning = true
        roundQueue = rounds
        totalRounds = rounds.count
        currentRoundIndex = 0
        output = "=== AUTO-RUN: \(rounds.count) rounds queued ===\n"
        output += "Log file: Documents/auto_run_results.txt\n"
        output += "Rounds: \(rounds.map { String($0) }.joined(separator: ", "))\n\n"
        sharedRunner = self

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var cRounds = rounds.map { Int32($0) }
            run_ave_batch(&cRounds, Int32(cRounds.count), logCallback)
            DispatchQueue.main.async {
                self?.output += "\n=== AUTO-RUN COMPLETE ===\n"
                self?.output += "Results saved to: Documents/auto_run_results.txt\n"
                self?.output += "\n--- Done ---\n"
                self?.isRunning = false
            }
        }
    }
}

struct ContentView: View {
    @StateObject private var runner = RoundRunner()
    @State private var roundText: String = "999"
    @FocusState private var isFocused: Bool

    let presets: [(String, Int)] = [
        ("Bridge Test", -1),
        ("Diagnostic Suite", 999),
        ("Full Chain", 1000),
        ("CMM Splice", 500),
        ("KASLR Scan", 516),
        ("KASLR Slide", 560),
        ("API Fuzz", 594),
        ("API Diag", 593),
        ("Serialize", 592),
        ("IOSurf Enum", 591),
        ("JPEG Probe", 590),
        ("AVE Kernel", 589),
        ("CS+IOSurf", 588),
        ("IOSurf JIT", 587),
        ("BMP Overflow", 586),
        ("VM+CG Probe", 585),
        ("CG Zone OOB", 584),
        ("TIFF OOB", 583),
        ("OOB+FPtr", 582),
        ("Weaponize", 581),
        ("FPtr Redir", 580),
        ("GOT Hijack", 579),
        ("DCow GOT", 578),
        ("BPlist Deser", 577),
        ("DCow Ents", 576),
        ("IOSurf KR/W", 575),
        ("CS Invalid", 574),
        ("Kern Cred", 573),
        ("SB Escape", 572),
        ("DirtyCow+IOKit", 571),
        ("UAF Spray", 570),
        ("OOL Corrupt", 567),
        ("Surf Redir", 568),
        ("SPTM KRead", 569),
        ("TOCTOU", 566),
        ("KPtr Prove", 562),
        ("Heap Geom", 563),
        ("Exploit 64K", 564),
        ("JIT+SPTM", 565),
        ("Cred Patch", 520),
        ("sysctl KASLR", 532),
        ("JIT Probe", 522),
        ("Cache Probe", 531),
        ("SPTM Race", 517),
        ("2-Thread Race", 534),
        ("GPU GMMU Race", 551),
        ("IOSurf GPU Race", 552),
        ("VFS TOCTOU", 553),
        ("AGX Probe", 554),
        ("Proc Walk", 518),
        ("Offset Extract", 540),
        ("Sandbox Profile", 541),
        ("csops Spray", 547),
        ("MIE Detect", 548),
        ("IOSurf Leak", 549),
    ]

    let autoRunRounds = [
        532,  // sysctl KASLR
        522,  // JIT Probe
        531,  // Cache Probe
        534,  // 2-Thread SPTM Race
        517,  // SPTM Race
        518,  // Proc Walk
        540,  // Offset Extract
        547,  // csops Spray
        548,  // MIE Detect (IOSurface)
        549,  // IOSurf Leak
        551,  // GPU GMMU Race
        552,  // IOSurf GPU Race
        553,  // VFS TOCTOU
        554,  // AGX Probe
        562,  // KPtr Provenance
    ]

    var body: some View {
        NavigationStack {
            VStack(spacing: 12) {
                HStack {
                    TextField("Round #", text: $roundText)
                        .keyboardType(.numberPad)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 80)
                        .focused($isFocused)

                    Button(action: {
                        isFocused = false
                        if let round = Int(roundText) {
                            runner.run(round: round)
                        }
                    }) {
                        Text(runner.isRunning ? "Running..." : "Run")
                            .bold()
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(runner.isRunning)

                    Button("Clear") {
                        runner.output = ""
                    }
                    .buttonStyle(.bordered)

                    Button(action: {
                        runner.runAll(rounds: autoRunRounds)
                    }) {
                        Text("Auto-Run All")
                            .bold()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.green)
                    .disabled(runner.isRunning)
                }
                .padding(.horizontal)

                if runner.isRunning && runner.totalRounds > 0 {
                    ProgressView(value: Double(runner.currentRoundIndex),
                                 total: Double(runner.totalRounds))
                        .padding(.horizontal)
                    Text("Round \(runner.currentRoundIndex) of \(runner.totalRounds)")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }

                let columns = [
                    GridItem(.adaptive(minimum: 100), spacing: 8)
                ]
                ScrollView(.vertical, showsIndicators: true) {
                    LazyVGrid(columns: columns, spacing: 8) {
                        ForEach(presets, id: \.1) { name, round in
                            Button(action: {
                                roundText = "\(round)"
                                runner.run(round: round)
                            }) {
                                Text(name)
                                    .font(.system(.body, weight: .semibold))
                                    .frame(maxWidth: .infinity, minHeight: 56)
                            }
                            .buttonStyle(.bordered)
                            .disabled(runner.isRunning)
                        }
                    }
                    .padding(.horizontal)
                }
                .frame(maxHeight: 200)

                ScrollViewReader { proxy in
                    ScrollView {
                        Text(runner.output)
                            .font(.system(.caption, design: .monospaced))
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                            .id("output")
                    }
                    .background(Color(.systemGray6))
                    .cornerRadius(8)
                    .padding(.horizontal)
                    .onChange(of: runner.output) { _ in
                        proxy.scrollTo("output", anchor: .bottom)
                    }
                }
            }
            .navigationTitle("AVE Research")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}
