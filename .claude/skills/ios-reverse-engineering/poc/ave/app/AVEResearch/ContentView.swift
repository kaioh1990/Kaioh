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

    func run(round: Int) {
        guard !isRunning else { return }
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
        ("Cred Patch", 520),
        ("Offset Extract", 540),
        ("Sandbox Profile", 541),
        ("csops Spray", 547),
        ("MIE Detect", 548),
        ("IOSurf Leak", 549),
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
                }
                .padding(.horizontal)

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(presets, id: \.1) { name, round in
                            Button(name) {
                                roundText = "\(round)"
                                runner.run(round: round)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .disabled(runner.isRunning)
                        }
                    }
                    .padding(.horizontal)
                }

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
