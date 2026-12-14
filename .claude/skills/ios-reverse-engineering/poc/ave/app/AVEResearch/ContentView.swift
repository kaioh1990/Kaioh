import SwiftUI

// MARK: - Shared Log Callback Plumbing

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

// MARK: - Root View

struct ContentView: View {
    @StateObject private var diary = ResearchDiary()
    @StateObject private var engine = AutonomousEngine()
    @StateObject private var runner = RoundRunner()

    var body: some View {
        TabView {
            ResearchTab(engine: engine, runner: runner, diary: diary)
                .tabItem { Label("Research", systemImage: "flask") }

            DiaryTab(diary: diary)
                .tabItem { Label("Diary", systemImage: "book") }

            StrategyTab(engine: engine, diary: diary)
                .tabItem { Label("Strategy", systemImage: "cpu") }
        }
        .tint(.blue)
    }
}

// MARK: - Research Tab (Main Execution)

struct ResearchTab: View {
    @ObservedObject var engine: AutonomousEngine
    @ObservedObject var runner: RoundRunner
    @ObservedObject var diary: ResearchDiary
    @State private var roundText = ""
    @FocusState private var isFocused: Bool

    private var isAnyRunning: Bool { runner.isRunning || engine.isRunning }

    private let quickActions: [(String, Int)] = [
        ("Sel 32 Info Leak", 598),
        ("memoryUsed Exploit", 597),
        ("Diagnostic Suite", 999),
        ("IOSurf Enum", 591),
        ("Serialize Probe", 592),
        ("API Diagnostic", 593),
        ("API Fuzz", 594),
        ("JPEG Probe", 590),
        ("Bridge Test", -1),
    ]

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                engineBanner
                quickActionGrid
                customRoundBar
                outputConsole
            }
            .navigationTitle("AVE Research")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private var engineBanner: some View {
        Group {
            if engine.isRunning {
                VStack(spacing: 6) {
                    HStack {
                        Image(systemName: "cpu")
                        Text(engine.phase.rawValue)
                            .font(.headline)
                        Spacer()
                        Text(engine.statusMessage)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    if engine.totalSteps > 0 {
                        ProgressView(value: engine.progress)
                        Text("Step \(engine.currentStep)/\(engine.totalSteps) — Round \(engine.currentRound)")
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                    Button("Stop Engine", role: .destructive) { engine.stop() }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                }
                .padding(12)
                .background(.ultraThinMaterial)
            }
        }
    }

    private var quickActionGrid: some View {
        ScrollView(.vertical, showsIndicators: false) {
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 160), spacing: 12)], spacing: 12) {
                // Autonomous button
                Button {
                    engine.start(diary: diary)
                } label: {
                    Label("Autonomous Run", systemImage: "play.circle.fill")
                        .font(.system(.title3, weight: .bold))
                        .frame(maxWidth: .infinity, minHeight: 80)
                }
                .buttonStyle(.borderedProminent)
                .tint(.green)
                .disabled(isAnyRunning)

                // Quick actions
                ForEach(quickActions, id: \.1) { name, round in
                    Button {
                        engine.runSingleRound(round, diary: diary)
                    } label: {
                        Text(name)
                            .font(.system(.body, weight: .semibold))
                            .frame(maxWidth: .infinity, minHeight: 72)
                    }
                    .buttonStyle(.bordered)
                    .disabled(isAnyRunning)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
        }
        .frame(maxHeight: 200)
    }

    private var customRoundBar: some View {
        HStack(spacing: 10) {
            TextField("Round #", text: $roundText)
                .keyboardType(.numberPad)
                .textFieldStyle(.roundedBorder)
                .frame(width: 90)
                .focused($isFocused)

            Button("Run") {
                isFocused = false
                if let round = Int(roundText) {
                    engine.runSingleRound(round, diary: diary)
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(isAnyRunning || roundText.isEmpty)

            Spacer()

            Button("Clear Log") {
                engine.output = ""
                runner.output = ""
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
    }

    private var outputConsole: some View {
        let text = engine.isRunning ? engine.output : (runner.output.isEmpty ? engine.output : runner.output)
        return ScrollViewReader { proxy in
            ScrollView {
                Text(text.isEmpty ? "Ready. Tap a button or enter a round number." : text)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(text.isEmpty ? .secondary : .primary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
                    .id("bottom")
            }
            .background(Color(.systemGray6))
            .clipShape(RoundedRectangle(cornerRadius: 10))
            .padding(.horizontal, 16)
            .padding(.bottom, 8)
            .onChange(of: text) { _ in
                proxy.scrollTo("bottom", anchor: .bottom)
            }
        }
    }
}

// MARK: - Diary Tab

struct DiaryTab: View {
    @ObservedObject var diary: ResearchDiary
    @State private var selectedCategory: DiaryCategory?
    @State private var showingAddEntry = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                categoryFilter
                entryList
            }
            .navigationTitle("Research Diary")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button { showingAddEntry = true } label: {
                        Image(systemName: "plus.circle.fill")
                    }
                }
            }
            .sheet(isPresented: $showingAddEntry) {
                AddEntrySheet(diary: diary, isPresented: $showingAddEntry)
            }
        }
    }

    private var categoryFilter: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                FilterChip(label: "All", icon: "tray.full",
                           isSelected: selectedCategory == nil) {
                    selectedCategory = nil
                }
                ForEach(DiaryCategory.allCases) { cat in
                    FilterChip(label: cat.rawValue, icon: cat.icon,
                               isSelected: selectedCategory == cat) {
                        selectedCategory = (selectedCategory == cat) ? nil : cat
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 8)
        }
    }

    private var entryList: some View {
        let filtered = diary.filtered(by: selectedCategory)
        return List {
            if filtered.isEmpty {
                Text("No entries yet.")
                    .foregroundStyle(.secondary)
            }
            ForEach(filtered) { entry in
                NavigationLink {
                    DiaryEntryDetail(entry: entry)
                } label: {
                    DiaryRow(entry: entry)
                }
            }
        }
        .listStyle(.plain)
    }
}

struct FilterChip: View {
    let label: String
    let icon: String
    let isSelected: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Label(label, systemImage: icon)
                .font(.caption)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(isSelected ? Color.accentColor : Color(.systemGray5))
                .foregroundStyle(isSelected ? .white : .primary)
                .clipShape(Capsule())
        }
    }
}

struct DiaryRow: View {
    let entry: DiaryEntry

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Image(systemName: entry.category.icon)
                    .foregroundStyle(.secondary)
                    .font(.caption)
                Text(entry.title)
                    .font(.subheadline.weight(.semibold))
                    .lineLimit(1)
            }
            Text(entry.body)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(2)
            HStack {
                if let round = entry.roundNumber {
                    Text("R\(round)")
                        .font(.caption2.weight(.bold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.accentColor.opacity(0.15))
                        .clipShape(Capsule())
                }
                Text(entry.timestamp, style: .relative)
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
        }
        .padding(.vertical, 4)
    }
}

struct DiaryEntryDetail: View {
    let entry: DiaryEntry

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Label(entry.category.rawValue, systemImage: entry.category.icon)
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(Color.accentColor.opacity(0.15))
                        .clipShape(Capsule())
                    if let round = entry.roundNumber {
                        Text("Round \(round)")
                            .font(.caption.weight(.bold))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .background(Color.orange.opacity(0.15))
                            .clipShape(Capsule())
                    }
                }
                Text(entry.timestamp, format: .dateTime)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text(entry.body)
                    .font(.body)
                if !entry.tags.isEmpty {
                    FlowLayout(spacing: 6) {
                        ForEach(entry.tags, id: \.self) { tag in
                            Text("#\(tag)")
                                .font(.caption2)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Color(.systemGray5))
                                .clipShape(Capsule())
                        }
                    }
                }
            }
            .padding(16)
        }
        .navigationTitle(entry.title)
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct FlowLayout: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let result = layout(proposal: proposal, subviews: subviews)
        return result.size
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let result = layout(proposal: proposal, subviews: subviews)
        for (idx, pos) in result.positions.enumerated() {
            subviews[idx].place(at: CGPoint(x: bounds.minX + pos.x, y: bounds.minY + pos.y),
                                proposal: .unspecified)
        }
    }

    private func layout(proposal: ProposedViewSize, subviews: Subviews) -> (size: CGSize, positions: [CGPoint]) {
        let maxW = proposal.width ?? .infinity
        var positions: [CGPoint] = []
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowH: CGFloat = 0

        for sub in subviews {
            let size = sub.sizeThatFits(.unspecified)
            if x + size.width > maxW && x > 0 {
                x = 0
                y += rowH + spacing
                rowH = 0
            }
            positions.append(CGPoint(x: x, y: y))
            rowH = max(rowH, size.height)
            x += size.width + spacing
        }

        return (CGSize(width: maxW, height: y + rowH), positions)
    }
}

struct AddEntrySheet: View {
    @ObservedObject var diary: ResearchDiary
    @Binding var isPresented: Bool
    @State private var title = ""
    @State private var body_ = ""
    @State private var category: DiaryCategory = .note
    @State private var roundStr = ""
    @State private var tagsStr = ""

    var body: some View {
        NavigationStack {
            Form {
                Picker("Category", selection: $category) {
                    ForEach(DiaryCategory.allCases) { cat in
                        Label(cat.rawValue, systemImage: cat.icon).tag(cat)
                    }
                }
                TextField("Title", text: $title)
                TextField("Round # (optional)", text: $roundStr)
                    .keyboardType(.numberPad)
                TextField("Tags (comma-separated)", text: $tagsStr)
                Section("Details") {
                    TextEditor(text: $body_)
                        .frame(minHeight: 120)
                }
            }
            .navigationTitle("New Entry")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { isPresented = false }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        let tags = tagsStr.split(separator: ",")
                            .map { $0.trimmingCharacters(in: .whitespaces) }
                            .filter { !$0.isEmpty }
                        diary.add(category: category, title: title, body: body_,
                                  round: Int(roundStr), tags: tags)
                        isPresented = false
                    }
                    .disabled(title.isEmpty)
                }
            }
        }
    }
}

// MARK: - Strategy Tab

struct StrategyTab: View {
    @ObservedObject var engine: AutonomousEngine
    @ObservedObject var diary: ResearchDiary

    var body: some View {
        NavigationStack {
            List {
                Section("Engine Status") {
                    HStack {
                        Label("Phase", systemImage: "gauge")
                        Spacer()
                        Text(engine.phase.rawValue)
                            .foregroundStyle(.secondary)
                    }
                    HStack {
                        Label("Rounds Completed", systemImage: "checkmark.circle")
                        Spacer()
                        Text("\(engine.roundResults.count)")
                            .foregroundStyle(.secondary)
                    }
                }

                Section("Strategies") {
                    ForEach(StrategyID.allCases) { strat in
                        let rec = engine.strategyRecords[strat]
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 4) {
                                    if strat.isDeadEnd {
                                        Image(systemName: "xmark.octagon.fill")
                                            .foregroundStyle(.red)
                                            .font(.caption)
                                    }
                                    Text(strat.rawValue)
                                        .font(.subheadline.weight(.semibold))
                                        .strikethrough(rec?.isExhausted == true)
                                }
                                Text(strat.description)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                if let r = rec, r.timesRun > 0 {
                                    Text("Run \(r.timesRun)x — \(r.lastResult)")
                                        .font(.caption2)
                                        .foregroundStyle(.tertiary)
                                }
                            }
                            Spacer()
                            if !(rec?.isExhausted ?? false) && !strat.isDeadEnd {
                                Button {
                                    engine.runStrategy(strat, diary: diary)
                                } label: {
                                    Image(systemName: "play.fill")
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(engine.isRunning)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }

                if !engine.roundResults.isEmpty {
                    Section("Recent Results (last 20)") {
                        ForEach(engine.roundResults.suffix(20).reversed(), id: \.timestamp) { result in
                            HStack {
                                Text("R\(result.round)")
                                    .font(.caption.weight(.bold).monospaced())
                                Text(result.strategyID.rawValue)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Image(systemName: result.crashed ? "exclamationmark.triangle" : "checkmark.circle")
                                    .foregroundStyle(result.crashed ? .red : .green)
                                    .font(.caption)
                            }
                        }
                    }
                }
            }
            .navigationTitle("Strategy Map")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}
