import SwiftUI
import CoreImage

/// Build 55: edit a photo before it goes out — filters, crop (free, 1:1, 4:5, 16:9), quarter
/// turns, mirror (0.55 hotfix) and straighten. Used for photos in chat (after picking or taking one), and as the
/// "Adjust" step of the post and story editor. What comes back is plain JPEG pixels
/// (`PhotoEdit.render`), and the send path strips it again as it always does.
struct PhotoEditorView: View {
    let original: Data
    var doneTitle = "Done"
    var initialTool: Tool = .filters
    /// The edited picture (the original itself when nothing was changed). Never called with the
    /// original when an edit failed to render: the editor stays open and says so.
    var onDone: (Data) -> Void
    var onCancel: () -> Void = {}

    enum Tool: String, CaseIterable { case filters = "Filters", crop = "Crop" }

    @State private var state = PhotoEditState()
    @State private var tool: Tool = .filters
    /// The picture upright and small enough to edit live.
    @State private var working: CIImage?
    @State private var preview: CGImage?
    @State private var thumbs: [PhotoFilter: CGImage] = [:]
    @State private var exporting = false
    /// The edit could not be rendered (build 54 review, M4): said here, and nothing is sent.
    @State private var exportFailed = false
    /// The crop rectangle while a handle or the box is being dragged (fractions of the frame).
    @State private var dragStart: CGRect?

    private static let previewEdge = 1600

    /// The turned and straightened frame the crop is a part of, in pixels of `working`.
    private var frameSize: CGSize {
        guard let w = working else { return CGSize(width: 1, height: 1) }
        return PhotoEdit.turnedSize(w.extent.size, quarterTurns: state.quarterTurns)
    }

    var body: some View {
        VStack(spacing: 0) {
            topBar
            GeometryReader { geo in
                ZStack {
                    Color.black
                    if tool == .crop { cropCanvas(in: geo.size) } else { filteredCanvas(in: geo.size) }
                }
            }
            controls
        }
        .background(Color.black.ignoresSafeArea())
        #if os(macOS)
        .frame(minWidth: 560, minHeight: 680)
        #endif
        .task {
            guard working == nil else { return }
            let data = original
            let img = await Task.detached { PhotoEdit.uprightImage(data, maxEdge: Self.previewEdge) }.value
            working = img
            rerender()
            makeThumbs()
        }
        .onChange(of: state) { _, _ in rerender() }
        .onAppear { tool = initialTool }
        .accessibilityIdentifier("photoEditor")
        .alert("Couldn't save the edit", isPresented: $exportFailed) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(EditExport.failedSentence)
        }
    }

    // MARK: Bars

    private var topBar: some View {
        HStack {
            Button("Cancel") { onCancel() }
                .buttonStyle(.plain).font(.skBody).foregroundStyle(.white.opacity(0.85))
                .keyboardShortcut(.cancelAction)
            Spacer()
            Picker("Tool", selection: $tool) {
                ForEach(Tool.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented).labelsHidden().frame(width: 200)
            Spacer()
            Button { finish() } label: {
                if exporting { ProgressView().controlSize(.small).tint(.black) } else { Text(doneTitle).font(.skBody.weight(.semibold)) }
            }
            .buttonStyle(.plain).foregroundStyle(.black)
            .padding(.horizontal, 14).padding(.vertical, 7)
            .background(.white, in: Capsule())
            .disabled(working == nil || exporting)
            .keyboardShortcut(.defaultAction)
            .accessibilityIdentifier("photoEditor.done")
        }
        .padding(.horizontal, 16).padding(.vertical, 10)
    }

    @ViewBuilder private var controls: some View {
        switch tool {
        case .filters: filterStrip
        case .crop: cropControls
        }
    }

    private var filterStrip: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 10) {
                ForEach(PhotoFilter.allCases) { f in
                    Button { state.filter = f } label: {
                        VStack(spacing: 6) {
                            Group {
                                if let t = thumbs[f] { Image(decorative: t, scale: 1).resizable().scaledToFill() }
                                else { Rectangle().fill(.white.opacity(0.08)) }
                            }
                            .frame(width: 62, height: 62)
                            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .strokeBorder(state.filter == f ? .white : .white.opacity(0.12), lineWidth: state.filter == f ? 2 : 1))
                            Text(f.rawValue).font(.skCaption.weight(state.filter == f ? .semibold : .regular))
                                .foregroundStyle(state.filter == f ? .white : .white.opacity(0.6))
                        }
                        .padding(4)
                    }
                    .buttonStyle(.skRow)
                    .accessibilityLabel("\(f.rawValue) filter")
                    .accessibilityAddTraits(state.filter == f ? .isSelected : [])
                }
            }
            .padding(.horizontal, 12).padding(.vertical, 10)
        }
    }

    private var cropControls: some View {
        VStack(spacing: 12) {
            HStack(spacing: 8) {
                ForEach(CropAspect.allCases) { a in
                    Button {
                        state.aspect = a
                        state.crop = PhotoEdit.fitted(a, in: frameSize)
                    } label: {
                        Text(a.rawValue).font(.skFootnote.weight(.semibold))
                            .foregroundStyle(state.aspect == a ? .black : .white)
                            .padding(.horizontal, 12).padding(.vertical, 6)
                            .background(state.aspect == a ? AnyShapeStyle(.white) : AnyShapeStyle(.white.opacity(0.12)), in: Capsule())
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(state.aspect == a ? .isSelected : [])
                }
                Spacer()
                Button {
                    // Mirror comes after the turns: while mirrored, a clockwise turn on screen is
                    // a counter-clockwise one underneath.
                    state.quarterTurns = (state.quarterTurns + (state.mirrored ? 3 : 1)) % 4
                    state.crop = PhotoEdit.fitted(state.aspect, in: frameSize)
                } label: {
                    Image(systemName: "rotate.right").font(.system(size: 16, weight: .semibold)).foregroundStyle(.white)
                        .frame(width: 36, height: 36)
                }
                .buttonStyle(SkRowButtonStyle(cornerRadius: 18))
                .accessibilityLabel("Rotate 90 degrees")
                Button {
                    state.toggleMirror()
                } label: {
                    Image(systemName: "arrow.left.and.right.righttriangle.left.righttriangle.right")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(state.mirrored ? Color.skAccent : .white)
                        .frame(width: 36, height: 36)
                }
                .buttonStyle(SkRowButtonStyle(cornerRadius: 18))
                .accessibilityLabel("Mirror")
                .accessibilityAddTraits(state.mirrored ? .isSelected : [])
                .accessibilityIdentifier("photo.mirror")
                Button {
                    state = PhotoEditState(filter: state.filter)
                } label: {
                    Text("Reset").font(.skFootnote).foregroundStyle(.white.opacity(0.8))
                        .padding(.horizontal, 10).padding(.vertical, 8)
                }
                .buttonStyle(.skRow)
            }
            HStack(spacing: 10) {
                Image(systemName: "level").font(.skFootnote).foregroundStyle(.white.opacity(0.6))
                Slider(value: $state.straighten, in: -PhotoEdit.maxStraighten...PhotoEdit.maxStraighten, step: 0.5)
                    .tint(.white)
                    .accessibilityLabel("Straighten")
                Text(String(format: "%+.1f°", state.straighten)).font(.skCaption.monospacedDigit())
                    .foregroundStyle(.white.opacity(0.7)).frame(width: 48, alignment: .trailing)
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 12)
    }

    // MARK: Canvases

    /// The finished look (filter + crop), fitted.
    @ViewBuilder private func filteredCanvas(in size: CGSize) -> some View {
        if let preview {
            Image(decorative: preview, scale: 1).resizable().scaledToFit()
                .frame(maxWidth: size.width - 24, maxHeight: size.height - 24)
        } else {
            ProgressView().tint(.white)
        }
    }

    /// The whole turned + straightened picture with the crop box over it.
    @ViewBuilder private func cropCanvas(in size: CGSize) -> some View {
        if let full = fullFrame {
            let fs = frameSize
            let scale = min((size.width - 32) / fs.width, (size.height - 32) / fs.height)
            let shown = CGSize(width: fs.width * scale, height: fs.height * scale)
            let box = CGRect(x: state.crop.minX * shown.width, y: state.crop.minY * shown.height,
                             width: state.crop.width * shown.width, height: state.crop.height * shown.height)
            ZStack(alignment: .topLeading) {
                Image(decorative: full, scale: 1).resizable().frame(width: shown.width, height: shown.height)
                // Dim outside the crop.
                Path { p in
                    p.addRect(CGRect(origin: .zero, size: shown))
                    p.addRect(box)
                }
                .fill(.black.opacity(0.55), style: FillStyle(eoFill: true))
                .allowsHitTesting(false)
                cropBox(box, shown: shown)
            }
            .frame(width: shown.width, height: shown.height)
        } else {
            ProgressView().tint(.white)
        }
    }

    private func cropBox(_ box: CGRect, shown: CGSize) -> some View {
        ZStack(alignment: .topLeading) {
            Rectangle().strokeBorder(.white, lineWidth: 1.5)
                .overlay {
                    // Thirds.
                    Path { p in
                        for i in 1...2 {
                            let x = box.width * CGFloat(i) / 3, y = box.height * CGFloat(i) / 3
                            p.move(to: CGPoint(x: x, y: 0)); p.addLine(to: CGPoint(x: x, y: box.height))
                            p.move(to: CGPoint(x: 0, y: y)); p.addLine(to: CGPoint(x: box.width, y: y))
                        }
                    }
                    .stroke(.white.opacity(0.35), lineWidth: 0.5)
                }
                .frame(width: box.width, height: box.height)
                .contentShape(Rectangle())
                .gesture(DragGesture().onChanged { v in
                    let start = dragStart ?? state.crop
                    dragStart = start
                    var r = start
                    r.origin.x += v.translation.width / shown.width
                    r.origin.y += v.translation.height / shown.height
                    state.crop = PhotoEdit.clamped(r, aspect: state.aspect, in: frameSize)
                }.onEnded { _ in dragStart = nil })
                .offset(x: box.minX, y: box.minY)
                .accessibilityLabel("Crop area")
            // Bottom-right handle resizes (a fixed shape keeps its shape).
            Circle().fill(.white).frame(width: 22, height: 22)
                .shadow(radius: 2)
                .contentShape(Rectangle().size(width: 44, height: 44))
                .offset(x: box.maxX - 11, y: box.maxY - 11)
                .gesture(DragGesture().onChanged { v in
                    let start = dragStart ?? state.crop
                    dragStart = start
                    var r = start
                    r.size.width += v.translation.width / shown.width
                    r.size.height += v.translation.height / shown.height
                    state.crop = PhotoEdit.clamped(r, aspect: state.aspect, in: frameSize)
                }.onEnded { _ in dragStart = nil })
                .accessibilityLabel("Resize crop")
        }
    }

    // MARK: Rendering

    @State private var fullFrame: CGImage?

    private func rerender() {
        guard let working else { return }
        let s = state
        Task.detached(priority: .userInitiated) {
            // The crop view shows the whole frame (turn + straighten, no crop, no filter).
            var frameOnly = s
            frameOnly.crop = CGRect(x: 0, y: 0, width: 1, height: 1)
            frameOnly.filter = .normal
            let f = PhotoEdit.apply(frameOnly, to: working)
            let p = PhotoEdit.apply(s, to: working)
            let fCG = PhotoEdit.context.createCGImage(f, from: f.extent)
            let pCG = PhotoEdit.context.createCGImage(p, from: p.extent)
            await MainActor.run {
                guard state == s else { return }
                fullFrame = fCG
                preview = pCG
            }
        }
    }

    private func makeThumbs() {
        guard let working else { return }
        Task.detached(priority: .utility) {
            let long = max(working.extent.width, working.extent.height)
            let small = working.transformed(by: CGAffineTransform(scaleX: 140 / long, y: 140 / long))
            var out: [PhotoFilter: CGImage] = [:]
            for f in PhotoFilter.allCases {
                let img = PhotoEdit.apply(PhotoEditState(filter: f), to: small)
                out[f] = PhotoEdit.context.createCGImage(img, from: img.extent)
            }
            await MainActor.run { thumbs = out }
        }
    }

    private func finish() {
        if state.isIdentity { onDone(original); return }
        exporting = true
        let s = state, data = original
        Task.detached(priority: .userInitiated) {
            let out = EditExport.finished(original: data, state: s)
            await MainActor.run {
                exporting = false
                // Never the unedited original in place of a failed edit (M4).
                if let out { onDone(out) } else { exportFailed = true }
            }
        }
    }
}

extension View {
    /// The photo editor full screen on iPhone, as a sheet on the Mac.
    @ViewBuilder func photoEditorCover<Item: Identifiable, C: View>(item: Binding<Item?>, @ViewBuilder content: @escaping (Item) -> C) -> some View {
        #if os(iOS)
        fullScreenCover(item: item, content: content)
        #else
        sheet(item: item, content: content)
        #endif
    }
}

/// A picked or taken photo waiting in the editor before it is sent.
struct PendingPhoto: Identifiable {
    let id = UUID()
    let data: Data
}
