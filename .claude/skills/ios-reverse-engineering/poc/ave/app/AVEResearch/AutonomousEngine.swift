import Foundation

enum ResearchPhase: String, Codable {
    case idle = "Idle"
    case probe = "Probe"
    case analyze = "Analyze"
    case adapt = "Adapt"
    case execute = "Execute"
    case evaluate = "Evaluate"
    case complete = "Complete"
}

enum StrategyID: String, Codable, CaseIterable, Identifiable {
    case iosurfaceEnum = "IOSurface Enumeration"
    case iosurfaceApiFuzz = "IOSurface API Fuzzing"
    case iosurfaceSerialize = "IOSurface Serialize Probe"
    case jpegProbe = "AppleJPEG Deep Probe"
    case imageFormatOOB = "Image Format OOB"
    case sptmRace = "SPTM Race (Dead End)"
    case kaslrProbe = "KASLR Probe (Shared Cache Only)"
    case dirtycow = "DirtyCow Variants"
    case credPatch = "Credential Patch"
    case sandboxEscape = "Sandbox Escape Chain"
    case diagnosticSuite = "Diagnostic Suite"
    case customRound = "Custom Round"

    var id: String { rawValue }

    var rounds: [Int] {
        switch self {
        case .iosurfaceEnum: return [591, 548, 549]
        case .iosurfaceApiFuzz: return [594, 593]
        case .iosurfaceSerialize: return [592]
        case .jpegProbe: return [590]
        case .imageFormatOOB: return [583, 584, 585, 586]
        case .sptmRace: return [517, 534, 551, 565]
        case .kaslrProbe: return [532, 531, 560]
        case .dirtycow: return [571, 576, 578]
        case .credPatch: return [520, 573]
        case .sandboxEscape: return [572, 574, 575]
        case .diagnosticSuite: return [999]
        case .customRound: return []
        }
    }

    var isDeadEnd: Bool {
        switch self {
        case .sptmRace, .kaslrProbe: return true
        default: return false
        }
    }

    var description: String {
        switch self {
        case .iosurfaceEnum:
            return "Enumerate IOSurface client types and reachable selectors"
        case .iosurfaceApiFuzz:
            return "Fuzz IOSurface framework API with varied params"
        case .iosurfaceSerialize:
            return "Probe IOSurface serialization/deserialization paths"
        case .jpegProbe:
            return "Deep probe AppleJPEG driver interfaces"
        case .imageFormatOOB:
            return "Test image format parsing for OOB conditions"
        case .sptmRace:
            return "DEAD END: SPTM prevents page table races on A17+"
        case .kaslrProbe:
            return "DEAD END: Only measures shared cache, not kernel KASLR"
        case .dirtycow:
            return "DirtyCow-style COW race variants"
        case .credPatch:
            return "Kernel credential structure overwrite attempts"
        case .sandboxEscape:
            return "Sandbox escape via IOKit/entitlement paths"
        case .diagnosticSuite:
            return "Run full diagnostic suite to baseline capabilities"
        case .customRound:
            return "User-specified round number"
        }
    }
}

struct StrategyResult: Codable {
    let strategyID: StrategyID
    let round: Int
    let timestamp: Date
    let crashed: Bool
    let outputSummary: String
    let interestingFindings: [String]
}

struct StrategyRecord: Codable {
    let strategyID: StrategyID
    var timesRun: Int = 0
    var lastResult: String = "never run"
    var isExhausted: Bool = false
    var findings: [String] = []
}

class AutonomousEngine: ObservableObject {
    @Published var phase: ResearchPhase = .idle
    @Published var currentStrategy: StrategyID?
    @Published var currentRound: Int = 0
    @Published var isRunning = false
    @Published var statusMessage = "Ready"
    @Published var output = ""
    @Published var progress: Double = 0
    @Published var totalSteps: Int = 0
    @Published var currentStep: Int = 0
    @Published var strategyRecords: [StrategyID: StrategyRecord] = [:]
    @Published var roundResults: [StrategyResult] = []
    @Published var shouldStop = false

    weak var diary: ResearchDiary?

    private let resultsURL: URL
    private var outputCallback: ((String) -> Void)?

    init() {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        resultsURL = docs.appendingPathComponent("autonomous_results.json")
        loadState()
        for strat in StrategyID.allCases where strategyRecords[strat] == nil {
            strategyRecords[strat] = StrategyRecord(strategyID: strat)
        }
        applyKnownDeadEnds()
    }

    private func applyKnownDeadEnds() {
        strategyRecords[.sptmRace]?.isExhausted = true
        strategyRecords[.sptmRace]?.lastResult = "Dead end: SPTM prevents races on A17+"
        strategyRecords[.kaslrProbe]?.isExhausted = true
        strategyRecords[.kaslrProbe]?.lastResult = "Dead end: measures shared cache, not kernel"
    }

    func start(diary: ResearchDiary) {
        guard !isRunning else { return }
        self.diary = diary
        isRunning = true
        shouldStop = false
        output = ""
        log("=== AUTONOMOUS RESEARCH ENGINE STARTED ===\n")
        diary.add(category: .autonomous, title: "Autonomous Engine Started",
                  body: "Beginning autonomous research cycle.")
        advancePhase(.probe)
    }

    func stop() {
        shouldStop = true
        statusMessage = "Stopping after current round..."
        log("\n--- STOP REQUESTED ---\n")
    }

    func runStrategy(_ strategy: StrategyID, diary: ResearchDiary) {
        guard !isRunning else { return }
        self.diary = diary
        isRunning = true
        shouldStop = false
        output = ""
        currentStrategy = strategy
        log("=== MANUAL STRATEGY: \(strategy.rawValue) ===\n")
        executeStrategy(strategy)
    }

    func runSingleRound(_ round: Int, diary: ResearchDiary) {
        guard !isRunning else { return }
        self.diary = diary
        isRunning = true
        shouldStop = false
        output = ""
        currentStrategy = .customRound
        currentRound = round
        phase = .execute
        statusMessage = "Running round \(round)..."
        log("=== SINGLE ROUND: \(round) ===\n")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.executeRound(round)
            DispatchQueue.main.async {
                self?.phase = .idle
                self?.isRunning = false
                self?.statusMessage = "Round \(round) complete"
                self?.log("\n=== ROUND \(round) COMPLETE ===\n")
            }
        }
    }

    // MARK: - Phase Machine

    private func advancePhase(_ next: ResearchPhase) {
        DispatchQueue.main.async { [weak self] in
            self?.phase = next
        }

        switch next {
        case .probe:
            runProbePhase()
        case .analyze:
            runAnalyzePhase()
        case .adapt:
            runAdaptPhase()
        case .execute:
            break // started by adapt
        case .evaluate:
            runEvaluatePhase()
        case .complete:
            DispatchQueue.main.async { [weak self] in
                self?.isRunning = false
                self?.statusMessage = "Cycle complete — all viable strategies exhausted"
                self?.log("\n=== ALL STRATEGIES EXHAUSTED ===\n")
                self?.diary?.add(category: .autonomous,
                                 title: "Autonomous Cycle Complete",
                                 body: "All viable strategies have been tried or are exhausted.")
            }
        case .idle:
            DispatchQueue.main.async { [weak self] in
                self?.isRunning = false
            }
        }
    }

    private func runProbePhase() {
        statusMessage = "Probing: selecting best strategy..."
        log("\n[PROBE] Evaluating available strategies...\n")

        for strat in StrategyID.allCases {
            let rec = strategyRecords[strat] ?? StrategyRecord(strategyID: strat)
            let status = rec.isExhausted ? "EXHAUSTED" :
                         rec.timesRun == 0 ? "UNTRIED" :
                         "run \(rec.timesRun)x"
            log("  \(strat.rawValue): \(status)\n")
        }

        advancePhase(.analyze)
    }

    private func runAnalyzePhase() {
        statusMessage = "Analyzing: picking next strategy..."
        log("\n[ANALYZE] Selecting highest-priority strategy...\n")

        let priority: [StrategyID] = [
            .diagnosticSuite,
            .iosurfaceEnum,
            .iosurfaceSerialize,
            .iosurfaceApiFuzz,
            .jpegProbe,
            .imageFormatOOB,
            .dirtycow,
            .credPatch,
            .sandboxEscape,
        ]

        var chosen: StrategyID?
        for strat in priority {
            let rec = strategyRecords[strat] ?? StrategyRecord(strategyID: strat)
            if !rec.isExhausted && rec.timesRun < 3 {
                chosen = strat
                break
            }
        }

        if let strat = chosen {
            log("  -> Selected: \(strat.rawValue)\n")
            DispatchQueue.main.async { [weak self] in
                self?.currentStrategy = strat
            }
            advancePhase(.adapt)
        } else {
            log("  -> No viable strategies remain\n")
            advancePhase(.complete)
        }
    }

    private func runAdaptPhase() {
        guard let strat = currentStrategy else {
            advancePhase(.complete)
            return
        }

        statusMessage = "Adapting: preparing \(strat.rawValue)..."
        log("\n[ADAPT] Preparing strategy: \(strat.rawValue)\n")
        log("  Description: \(strat.description)\n")
        log("  Rounds: \(strat.rounds)\n")

        executeStrategy(strat)
    }

    private func executeStrategy(_ strategy: StrategyID) {
        let rounds = strategy.rounds
        guard !rounds.isEmpty else {
            log("  No rounds defined for this strategy\n")
            markStrategyExhausted(strategy, reason: "No rounds defined")
            advancePhase(.evaluate)
            return
        }

        DispatchQueue.main.async { [weak self] in
            self?.phase = .execute
            self?.totalSteps = rounds.count
            self?.currentStep = 0
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            for (idx, round) in rounds.enumerated() {
                guard self?.shouldStop != true else {
                    self?.log("\n--- Stopped by user ---\n")
                    break
                }

                DispatchQueue.main.async {
                    self?.currentStep = idx + 1
                    self?.currentRound = round
                    self?.progress = Double(idx + 1) / Double(rounds.count)
                    self?.statusMessage = "Executing \(strategy.rawValue) [\(idx+1)/\(rounds.count)] — Round \(round)"
                }

                self?.log("\n[EXECUTE] Round \(round) (\(idx+1)/\(rounds.count))...\n")
                self?.executeRound(round)

                let result = StrategyResult(
                    strategyID: strategy, round: round,
                    timestamp: Date(), crashed: false,
                    outputSummary: "Completed",
                    interestingFindings: []
                )
                DispatchQueue.main.async {
                    self?.roundResults.append(result)
                    self?.strategyRecords[strategy]?.timesRun += 1
                }
            }

            DispatchQueue.main.async { [weak self] in
                if self?.shouldStop == true {
                    self?.phase = .idle
                    self?.isRunning = false
                    self?.statusMessage = "Stopped"
                    self?.shouldStop = false
                } else {
                    self?.advancePhase(.evaluate)
                }
            }
        }
    }

    private func runEvaluatePhase() {
        guard let strat = currentStrategy else {
            advancePhase(.complete)
            return
        }

        statusMessage = "Evaluating results for \(strat.rawValue)..."
        log("\n[EVALUATE] Reviewing \(strat.rawValue) results...\n")

        let rec = strategyRecords[strat] ?? StrategyRecord(strategyID: strat)
        if rec.timesRun >= 2 {
            log("  Strategy run \(rec.timesRun)x with no breakthrough — marking exhausted\n")
            markStrategyExhausted(strat, reason: "No new findings after \(rec.timesRun) runs")
            diary?.add(category: .autonomous,
                       title: "Strategy Exhausted: \(strat.rawValue)",
                       body: "Ran \(rec.timesRun) times with no breakthrough. Moving on.")
        } else {
            log("  Strategy has remaining potential — may revisit\n")
        }

        saveState()

        if shouldStop {
            DispatchQueue.main.async { [weak self] in
                self?.phase = .idle
                self?.isRunning = false
                self?.shouldStop = false
            }
        } else {
            advancePhase(.probe)
        }
    }

    // MARK: - Round Execution

    private func executeRound(_ round: Int) {
        let semaphore = DispatchSemaphore(value: 0)

        let callback: @convention(c) (UnsafePointer<CChar>?) -> Void = { cStr in
            guard let cStr = cStr else { return }
            let line = String(cString: cStr)
            DispatchQueue.main.async {
                NotificationCenter.default.post(
                    name: .autonomousEngineOutput,
                    object: nil, userInfo: ["line": line])
            }
        }

        let observer = NotificationCenter.default.addObserver(
            forName: .autonomousEngineOutput, object: nil, queue: .main
        ) { [weak self] note in
            if let line = note.userInfo?["line"] as? String {
                self?.output += line
            }
        }

        run_ave_round(Int32(round), callback)
        NotificationCenter.default.removeObserver(observer)
    }

    // MARK: - Helpers

    private func markStrategyExhausted(_ strat: StrategyID, reason: String) {
        DispatchQueue.main.async { [weak self] in
            self?.strategyRecords[strat]?.isExhausted = true
            self?.strategyRecords[strat]?.lastResult = reason
        }
    }

    func log(_ msg: String) {
        DispatchQueue.main.async { [weak self] in
            self?.output += msg
        }
        let home = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let logFile = home.appendingPathComponent("autonomous_engine.log")
        if let data = msg.data(using: .utf8) {
            if FileManager.default.fileExists(atPath: logFile.path) {
                if let handle = try? FileHandle(forWritingTo: logFile) {
                    handle.seekToEndOfFile()
                    handle.write(data)
                    handle.closeFile()
                }
            } else {
                try? data.write(to: logFile)
            }
        }
    }

    // MARK: - Persistence

    private func saveState() {
        let state = EngineState(records: strategyRecords, results: roundResults)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        if let data = try? encoder.encode(state) {
            try? data.write(to: resultsURL, options: .atomic)
        }
    }

    private func loadState() {
        guard let data = try? Data(contentsOf: resultsURL) else { return }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        if let state = try? decoder.decode(EngineState.self, from: data) {
            strategyRecords = state.records
            roundResults = state.results
        }
    }

    struct EngineState: Codable {
        let records: [StrategyID: StrategyRecord]
        let results: [StrategyResult]
    }
}

extension Notification.Name {
    static let autonomousEngineOutput = Notification.Name("autonomousEngineOutput")
}
