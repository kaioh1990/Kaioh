import Foundation

enum DiaryCategory: String, Codable, CaseIterable, Identifiable {
    case finding = "Finding"
    case deadEnd = "Dead End"
    case breakthrough = "Breakthrough"
    case strategyChange = "Strategy Change"
    case hypothesis = "Hypothesis"
    case autonomous = "Autonomous"
    case note = "Note"

    var id: String { rawValue }

    var icon: String {
        switch self {
        case .finding: return "magnifyingglass"
        case .deadEnd: return "xmark.octagon"
        case .breakthrough: return "star.fill"
        case .strategyChange: return "arrow.triangle.turn.up.right.diamond"
        case .hypothesis: return "lightbulb"
        case .autonomous: return "cpu"
        case .note: return "note.text"
        }
    }
}

struct DiaryEntry: Codable, Identifiable {
    let id: UUID
    let timestamp: Date
    let category: DiaryCategory
    let title: String
    let body: String
    let roundNumber: Int?
    let tags: [String]

    init(category: DiaryCategory, title: String, body: String,
         roundNumber: Int? = nil, tags: [String] = []) {
        self.id = UUID()
        self.timestamp = Date()
        self.category = category
        self.title = title
        self.body = body
        self.roundNumber = roundNumber
        self.tags = tags
    }
}

class ResearchDiary: ObservableObject {
    @Published var entries: [DiaryEntry] = []
    private let fileURL: URL

    init() {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        fileURL = docs.appendingPathComponent("research_diary.json")
        load()
        if entries.isEmpty {
            seedHistoricalEntries()
            save()
        }
    }

    func add(_ entry: DiaryEntry) {
        entries.insert(entry, at: 0)
        save()
    }

    func add(category: DiaryCategory, title: String, body: String,
             round: Int? = nil, tags: [String] = []) {
        add(DiaryEntry(category: category, title: title, body: body,
                       roundNumber: round, tags: tags))
    }

    func filtered(by category: DiaryCategory?) -> [DiaryEntry] {
        guard let cat = category else { return entries }
        return entries.filter { $0.category == cat }
    }

    private func save() {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = .prettyPrinted
        if let data = try? encoder.encode(entries) {
            try? data.write(to: fileURL, options: .atomic)
        }
    }

    private func load() {
        guard let data = try? Data(contentsOf: fileURL) else { return }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        entries = (try? decoder.decode([DiaryEntry].self, from: data)) ?? []
    }

    private func seedHistoricalEntries() {
        let seed: [(DiaryCategory, String, String, Int?, [String])] = [
            (.note, "Project Kickoff: iOS 27 Security Research",
             """
             Starting authorized security research on personal devices:
             - iPad mini A17 Pro (iOS 27.0.1)
             - iPhone Duo A20 Pro (iOS 27.1)
             - MacBook Pro M1 Max (macOS, for fuzzing harness)

             Goal: Find exploitable kernel vulnerabilities on SPTM-era hardware. \
             The attack surface from an unprivileged app sandbox is narrow: \
             IOSurfaceRootUserClient, AppleJPEGDriver, and AGXAccelerator \
             are the main reachable IOUserClient classes.
             """,
             nil, ["setup", "devices", "scope"]),

            (.finding, "IOSurface: Only Type 0 Opens",
             """
             IOSurfaceRootUserClient type 0 is the only openable type. \
             Types 1-5 all return kIOReturnUnsupported. This narrows \
             the attack surface to whatever type 0 exposes.
             """,
             591, ["iosurface", "attack-surface"]),

            (.finding, "IOSurface: Raw IOKit Calls Return BAD_ARG",
             """
             Raw IOServiceOpen + IOConnectCallMethod returns 0xe00002c2 \
             (BAD_ARG) for every selector tested (0-100+). But the public \
             IOSurface framework API (IOSurfaceCreate, IOSurfaceLock, etc.) \
             works perfectly. This means iOS 27 IOSurface does NOT use \
             traditional IOKit external method dispatch. The framework \
             wraps the calls differently.
             """,
             592, ["iosurface", "api", "dispatch"]),

            (.deadEnd, "KASLR 'Bypass' Was Actually Shared Cache Measurement",
             """
             slide = 0x0. A real kernel slide is a big random value. Zero \
             means we measured something with no slide from our vantage \
             point: the shared cache at its own base. The timing-based \
             and sysctl approaches measured userspace layout, not kernel \
             KASLR. This is NOT a kernel information leak.

             Colleague feedback: "Zero means you measured something that \
             has no slide from your vantage point, which is the shared \
             cache at its own base."
             """,
             560, ["kaslr", "shared-cache", "dead-end"]),

            (.deadEnd, "SPTM Page Table Racing: Dead End on A17+",
             """
             Racing page tables on A17+ is a dead end. SPTM (Secure Page \
             Table Monitor) validates all page table modifications through \
             a hardware-enforced trust boundary. Multiple rounds of \
             two-thread races (517, 534, 551, 565) produced zero wins.

             Colleague: "don't fight it. Racing page tables on A17+ \
             is a dead end."
             """,
             565, ["sptm", "race", "dead-end"]),

            (.deadEnd, "AGX: Parked (Too Complex, Heavily Trodden)",
             """
             AGX accelerator probing parked per colleague advice: \
             "Complex, poorly documented, heavily trodden by full-time \
             teams." Better ROI elsewhere.
             """,
             554, ["agx", "dead-end"]),

            (.finding, "XML Parser Bug Found But Off-Surface",
             """
             Coverage-guided fuzzing found a getTag OOB read in \
             OSUnserializeXML. However, this is NOT on our reachable \
             attack surface. IOSurface uses OSUnserializeBinary, not XML. \
             The bug is real but an unprivileged attacker can't reach it \
             from the mapped surface.

             Colleague: "your one confirmed bug is not on your attack \
             surface... The reachable serialization path is \
             OSUnserializeBinary."
             """,
             nil, ["xml", "oob", "off-surface", "fuzzing"]),

            (.finding, "OSUnserializeBinary Parser: Robust (795M+ Execs, 0 Crashes)",
             """
             Structure-aware fuzzing of OSUnserializeBinary on MacBook Pro:
             - v9 fuzzer: 32M execs, 271 features, 0 crashes
             - v10 fuzzer: 795M execs, 255 features, 0 crashes
             - Coverage plateaued — parser itself is well-hardened
             - 8 targeted generators (IOSurface props, length overflow, \
               bad objref, stack underflow, dict desync, indexed mismatch, \
               deep nesting, many objects)

             The parser is NOT where the bugs are. The real bugs live in \
             what happens AFTER parsing: when IOSurface's set_value/ \
             get_value handlers consume the parsed objects.
             """,
             nil, ["fuzzing", "binary-parser", "plateaued", "coverage"]),

            (.strategyChange, "Pivot: Parser Hardened, Need Post-Parser Driver Logic",
             """
             With 795M+ executions and zero crashes, the parser is confirmed \
             robust. Two highest-ROI next steps:

             1. Static RE of IOSurface/AppleJPEG handler state machines — \
                logic bugs don't come from fuzzing, they come from reading \
                driver code
             2. Extend fuzzing harness beyond the parser — fuzz the full \
                set_value/get_value path including property handling logic

             Colleague: "The play against SPTM is logic bugs, and those \
             don't come from libFuzzer. They come from reading driver \
             state machines."
             """,
             nil, ["strategy", "static-re", "driver-logic"]),

            (.finding, "On-Device API Fuzzing: 6 Phases Complete, No Bugs",
             """
             Round 594 completed all 6 phases of on-device IOSurface API \
             fuzzing. Exercised IOSurfaceCreate with varied dimensions, \
             plane configs, pixel formats, and property combinations. \
             No kernel faults triggered.
             """,
             594, ["api-fuzz", "iosurface", "on-device"]),

            (.finding, "JIT Works via StikDebug Launch",
             """
             MAP_JIT succeeds when the app is launched through StikDebug. \
             This enables W^X-compliant JIT code generation, which could \
             be useful for more sophisticated exploit payloads if we find \
             a kernel bug. The app detects JIT status at launch via a \
             constructor that tests mmap with MAP_JIT.
             """,
             nil, ["jit", "stikdebug", "w^x"]),

            (.finding, "Image Format Probes: No Kernel-Reachable Bugs",
             """
             Explored TIFF OOB (583), CG zone OOB (584), VM+CG spray \
             (585), BMP overflow (586). These operate in userspace \
             CoreGraphics/ImageIO, not in kernel drivers. The PSP-style \
             "corrupted image triggers kernel bug" approach would need \
             a kernel-side image parser, which iOS 27 doesn't expose \
             from the app sandbox.
             """,
             586, ["image", "tiff", "bmp", "cg"]),

            (.hypothesis, "Corrupted File + AirDrop During Chain",
             """
             Ideas to explore later:
             1. Craft a corrupted PDF/TIFF and trigger processing during \
                an active exploit chain (similar to PSP TIFF exploit)
             2. AirDrop a crafted file during the chain to trigger a \
                different code path under kernel stress

             These need a kernel-reachable file parser to be viable. \
             Worth revisiting after static RE reveals driver internals.
             """,
             nil, ["hypothesis", "airdrop", "file-format"]),

            (.note, "Device Inventory",
             """
             iPad mini: UDID 00008130-000C14690141001C (iOS 27.0.1, A17 Pro)
             iPhone Duo: UDID 00008160-000A4C840E400036 (iOS 27.1, A20 Pro)
             MacBook Pro M1 Max: fuzzing harness host
             Xcode: DEVELOPMENT_TEAM=9QP5427NJJ
             Bundle: com.research.AVEResearch
             """,
             nil, ["devices", "config"]),
        ]

        for (cat, title, body, round, tags) in seed.reversed() {
            entries.append(DiaryEntry(category: cat, title: title,
                                      body: body, roundNumber: round, tags: tags))
        }
        entries.sort { $0.timestamp > $1.timestamp }
    }
}
