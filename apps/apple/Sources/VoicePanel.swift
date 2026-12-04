import SwiftUI
#if os(macOS)
import AppKit
#endif

// Staying in voice while chatting (next version): the surfaces of a call that runs while the
// user is somewhere else in the app. The call is app state (`VoiceCallState`, owned by
// `AppState` / `CallCoordinator`); these views only show it and never end it by going away.
//
// - Mac and iPad: `VoiceConnectedPanel` at the bottom of the sidebar (Mac: above the user panel;
//   iPad: above the you-bar on the channel page). Anything else that wants the sidebar's foot
//   (a game's mini board) goes ABOVE it, so the panel stays next to the user's own controls.
// - iPhone: `VoiceCallBar`, slim, above the you-bar on the channel page and at the top of the
//   chat page. Tapping it opens the full call view.
// - The full call view (`CallScreen`) has Minimize (back to chat, call running) and Leave.

/// The full call view as a sheet: Minimize returns to the app with the call still running
/// (Escape on the Mac); Leave is the red button in the view.
struct CallScreen: View {
    @EnvironmentObject private var app: AppState

    var body: some View {
        NavigationStack {
            CallView()
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button { app.callViewShown = false } label: {
                            Label("Minimize", systemImage: "chevron.down")
                        }
                        .labelStyle(.titleAndIcon)
                        .keyboardShortcut(.cancelAction)
                        .help("Back to chat. The call keeps going.")
                        .accessibilityIdentifier("call.minimize")
                    }
                }
        }
        .presentationBackground(.ultraThinMaterial)
    }
}

/// Where the voice panel goes: the full panel (Mac, iPad) or the slim bar (iPhone).
enum VoicePanelStyle { case full, bar }

/// Shows the voice panel (or bar) while a call is up, and nothing otherwise.
struct VoicePanelHost: View {
    var style: VoicePanelStyle
    @ObservedObject private var calls = CallCoordinator.shared

    var body: some View {
        if let call = calls.session {
            switch style {
            case .full: VoiceConnectedPanel(call: call)
            case .bar: VoiceCallBar(call: call)
            }
        }
    }

    /// The panel's height, for lists that keep their last rows clear of it.
    static let fullHeight: CGFloat = 86
    static let barHeight: CGFloat = 52
}

/// What the call is doing, in a word and a colour.
@MainActor
private func voiceStatus(_ call: CallSession) -> (text: String, color: Color) {
    switch call.phase {
    case .preparing, .connecting: return ("Connecting…", .orange)
    case .failed: return ("Disconnected", Color(red: 0.95, green: 0.35, blue: 0.35))
    case .connected:
        if call.quality == .lost { return (VoiceLinkQuality.lost.label, .orange) }
        return ("Voice connected", .green)
    }
}

/// The server's name for the panel ("General · Weekend Crew").
@MainActor
private func voiceRoomName(_ chat: ChatModel, _ call: CallSession) -> String {
    VoicePanelText.room(server: chat.serverGroups.first(where: { $0.serverId == call.serverId })?.name)
}

/// Mac and iPad: the "voice connected" panel at the bottom of the sidebar. Status and room, link
/// quality, and the controls: mute, deafen, camera, open the call, disconnect. (Screen sharing has
/// no control in this app yet.)
struct VoiceConnectedPanel: View {
    @EnvironmentObject private var app: AppState
    @EnvironmentObject private var chat: ChatModel
    @ObservedObject var call: CallSession

    var body: some View {
        let status = voiceStatus(call)
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Button { app.callViewShown = true } label: {
                    HStack(spacing: 8) {
                        VoiceQualityBars(quality: call.phase == .connected ? call.quality : .unknown,
                                         color: status.color, connected: call.phase == .connected)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(status.text).font(.skSubhead.weight(.semibold)).foregroundStyle(status.color).lineLimit(1)
                            Text(voiceRoomName(chat, call)).font(.skMicro).foregroundStyle(Color(white: 0.62)).lineLimit(1)
                        }
                        Spacer(minLength: 0)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(call.phase == .connected ? call.quality.label : status.text)
                .accessibilityLabel("\(status.text), \(voiceRoomName(chat, call)). Open the call")
                .accessibilityIdentifier("voice.panel.open")
                VoicePanelButton(system: "arrow.up.left.and.arrow.down.right", tint: nil, help: "Open the call",
                                 id: "voice.panel.expand") { app.callViewShown = true }
                VoicePanelButton(system: "phone.down.fill", tint: Color(red: 0.95, green: 0.35, blue: 0.35),
                                 help: "Disconnect", id: "voice.panel.leave") { app.leaveCall() }
            }
            HStack(spacing: 6) {
                VoicePanelToggle(system: call.micOn ? "mic.fill" : "mic.slash.fill", off: !call.micOn,
                                 help: call.micOn ? "Mute" : "Unmute", id: "voice.panel.mic") { Task { await call.toggleMic() } }
                VoicePanelToggle(system: call.deafened ? "speaker.slash.fill" : "headphones", off: call.deafened,
                                 help: call.deafened ? "Undeafen" : "Deafen", id: "voice.panel.deafen") { Task { await call.toggleDeafen() } }
                VoicePanelToggle(system: call.camOn ? "video.fill" : "video.slash.fill", off: false, on: call.camOn,
                                 help: call.camOn ? "Turn camera off" : "Turn camera on", id: "voice.panel.camera") {
                    Task { await call.toggleCamera() }
                }
                .disabled(call.phase != .connected || call.camBusy)
            }
            .disabled(call.phase == .failed)
        }
        .padding(.horizontal, 10).padding(.vertical, 8)
        .frame(height: VoicePanelHost.fullHeight)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .background(Color.black.opacity(0.35), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(.white.opacity(0.07), lineWidth: 1))
        .shadow(color: .black.opacity(0.35), radius: 8, y: 2)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("voice.panel")
    }
}

/// iPhone: the slim bar. Tapping it opens the full call view; mute and leave are on it, and a
/// camera that is on is marked (it is easy to forget with the call view closed).
struct VoiceCallBar: View {
    @EnvironmentObject private var app: AppState
    @EnvironmentObject private var chat: ChatModel
    @ObservedObject var call: CallSession

    var body: some View {
        let status = voiceStatus(call)
        HStack(spacing: 10) {
            Button { app.callViewShown = true } label: {
                HStack(spacing: 9) {
                    VoiceQualityBars(quality: call.phase == .connected ? call.quality : .unknown,
                                     color: status.color, connected: call.phase == .connected)
                    VStack(alignment: .leading, spacing: 0) {
                        Text(status.text).font(.skCaption.weight(.semibold)).foregroundStyle(status.color).lineLimit(1)
                        Text(voiceRoomName(chat, call)).font(.skMicro).foregroundStyle(.white.opacity(0.6)).lineLimit(1)
                    }
                    if call.camOn {
                        Image(systemName: "video.fill").font(.system(size: 11)).foregroundStyle(.white.opacity(0.8))
                            .accessibilityLabel("Camera on")
                    }
                    Spacer(minLength: 0)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("\(status.text), \(voiceRoomName(chat, call))\(call.camOn ? ", camera on" : ""). Open the call")
            .accessibilityIdentifier("voice.bar.open")
            Button { Task { await call.toggleMic() } } label: {
                Image(systemName: call.micOn ? "mic.fill" : "mic.slash.fill").font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(.white)
                    .frame(width: 34, height: 34)
                    .background(Circle().fill(call.micOn ? Color.white.opacity(0.12) : Color.red.opacity(0.85)))
            }
            .buttonStyle(.plain).disabled(call.phase == .failed)
            .accessibilityLabel(call.micOn ? "Mute" : "Unmute").accessibilityIdentifier("voice.bar.mic")
            Button { app.leaveCall() } label: {
                Image(systemName: "phone.down.fill").font(.system(size: 14, weight: .semibold)).foregroundStyle(.white)
                    .frame(width: 34, height: 34)
                    .background(Circle().fill(Color.red))
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Leave").accessibilityIdentifier("voice.bar.leave")
        }
        .padding(.leading, 14).padding(.trailing, 8)
        .frame(height: VoicePanelHost.barHeight)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 16, style: .continuous).strokeBorder(status.color.opacity(0.35), lineWidth: 1))
        .padding(.horizontal, 10).padding(.vertical, 4)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("voice.bar")
    }
}

/// Three bars for the link (all dim while connecting, or when the server has not measured yet).
private struct VoiceQualityBars: View {
    let quality: VoiceLinkQuality
    let color: Color
    let connected: Bool

    var body: some View {
        let lit = connected ? (quality == .unknown ? 3 : quality.bars) : 0
        HStack(alignment: .bottom, spacing: 2) {
            ForEach(0..<3, id: \.self) { i in
                RoundedRectangle(cornerRadius: 1).fill(i < lit ? color : Color.white.opacity(0.22))
                    .frame(width: 3, height: CGFloat(5 + i * 4))
            }
        }
        .frame(width: 15, height: 14, alignment: .bottom)
        .accessibilityHidden(true)
    }
}

/// One of the panel's two icon buttons on the top row (open, disconnect).
private struct VoicePanelButton: View {
    let system: String
    let tint: Color?
    let help: String
    let id: String
    let action: () -> Void
    @State private var hovering = false

    var body: some View {
        Button(action: action) {
            Image(systemName: system)
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(tint ?? Color(white: hovering ? 0.9 : 0.62))
                .frame(width: 28, height: 28)
                .background(hovering ? Color.white.opacity(0.07) : .clear, in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        #if os(macOS)
        .onHover { hovering = $0 }
        #endif
        .help(help)
        .accessibilityLabel(help)
        .accessibilityIdentifier(id)
    }
}

/// A control on the panel's lower row: red while it is off (muted, deafened); `on` lights it
/// (the camera).
private struct VoicePanelToggle: View {
    let system: String
    let off: Bool
    var on: Bool = false
    let help: String
    let id: String
    let action: () -> Void
    @State private var hovering = false

    var body: some View {
        Button(action: action) {
            Image(systemName: system)
                .font(.system(size: 13))
                .foregroundStyle(off ? Color(red: 0.95, green: 0.35, blue: 0.35) : (on ? Color.white : Color(white: hovering ? 0.9 : 0.7)))
                .frame(maxWidth: .infinity, minHeight: 28)
                .background(Color.white.opacity(on ? 0.16 : (hovering ? 0.1 : 0.06)),
                            in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        #if os(macOS)
        .onHover { hovering = $0 }
        #endif
        .help(help)
        .accessibilityLabel(help)
        .accessibilityIdentifier(id)
    }
}

/// Joining another voice room while in one: ask first, then move (one call at a time).
struct VoiceMoveConfirmation: ViewModifier {
    @EnvironmentObject private var app: AppState

    func body(content: Content) -> some View {
        content.confirmationDialog(
            "Switch voice channels?",
            isPresented: Binding(get: { app.call.pendingSwitch != nil }, set: { if !$0 { app.cancelCallMove() } }),
            titleVisibility: .visible
        ) {
            if let next = app.call.pendingSwitch {
                Button("Switch") { app.confirmCallMove(to: next) }
            }
            Button("Stay", role: .cancel) { app.cancelCallMove() }
        } message: {
            Text("You're already in a call. Switching leaves it and joins the other one.")
        }
    }
}

#if os(macOS)
/// The Mac's last main window is closing. The app runs on in the menu bar with every window
/// closed, and a call there would have no surface at all: the microphone must not stay on
/// unseen. This follows the window, not a view: a view that goes away or is re-created never
/// ends a call. (A minimized window still counts: it is one click away in the Dock.)
@MainActor
enum VoiceWindowRule {
    private static var observer: NSObjectProtocol?

    static func install(_ app: AppState) {
        guard observer == nil else { return }
        observer = NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification, object: nil, queue: .main) { [weak app] note in
            let closing = note.object as? NSWindow
            MainActor.assumeIsolated {
                guard let app, app.activeCall != nil, let closing, isMain(closing) else { return }
                let others = NSApp.windows.contains { $0 !== closing && isMain($0) && ($0.isVisible || $0.isMiniaturized) }
                if !others { app.leaveCall() }
            }
        }
    }

    /// A main window of the app: not a sheet (the call view), a panel, an alert or the menu-bar extra.
    private static func isMain(_ w: NSWindow) -> Bool {
        w.sheetParent == nil && w.parent == nil && w.canBecomeMain && w.frame.width > 300
    }
}
#endif
