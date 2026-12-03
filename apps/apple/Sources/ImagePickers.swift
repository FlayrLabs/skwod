#if os(iOS)
import SwiftUI
import PhotosUI
import UIKit
import AVFoundation
import UniformTypeIdentifiers

/// A camera capture sheet (UIKit's `UIImagePickerController`, since SwiftUI has no native camera).
/// Returns the captured photo as JPEG `Data`. Requires `NSCameraUsageDescription` in Info.plist.
/// Present it through `cameraCapture(isPresented:onCapture:)`, which checks the permission first.
struct CameraPicker: UIViewControllerRepresentable {
    var onCapture: (Data) -> Void
    @Environment(\.dismiss) private var dismiss

    func makeUIViewController(context: Context) -> UIImagePickerController {
        let picker = UIImagePickerController()
        picker.sourceType = .camera
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ controller: UIImagePickerController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    final class Coordinator: NSObject, UIImagePickerControllerDelegate, UINavigationControllerDelegate {
        let parent: CameraPicker
        init(_ parent: CameraPicker) { self.parent = parent }

        func imagePickerController(_ picker: UIImagePickerController,
                                   didFinishPickingMediaWithInfo info: [UIImagePickerController.InfoKey: Any]) {
            if let image = info[.originalImage] as? UIImage, let data = image.jpegData(compressionQuality: 0.85) {
                parent.onCapture(data)
            }
            parent.dismiss()
        }

        func imagePickerControllerDidCancel(_ picker: UIImagePickerController) {
            parent.dismiss()
        }
    }
}

enum CameraAccess {
    static var available: Bool { UIImagePickerController.isSourceTypeAvailable(.camera) }

    static var status: CameraGate.Status {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: return .authorized
        case .notDetermined: return .notDetermined
        case .restricted: return .restricted
        default: return .denied
        }
    }

    /// May the camera be shown? Asks the first time (the system prompt).
    static func granted() async -> Bool {
        switch CameraGate.decide(status) {
        case .present: return true
        case .ask: return await AVCaptureDevice.requestAccess(for: .video)
        case .refused: return false
        }
    }
}

/// Presents the camera when `isPresented` turns on — after checking the permission, so a camera
/// the user turned off is an explanation with a way to Settings, never a black screen.
private struct CameraCapture: ViewModifier {
    @Binding var isPresented: Bool
    var onCapture: (Data) -> Void
    @State private var showing = false
    @State private var refused = false

    func body(content: Content) -> some View {
        content
            .onChange(of: isPresented) { _, wanted in
                guard wanted else { return }
                Task { @MainActor in
                    if await CameraAccess.granted() { showing = true } else { refused = true }
                    isPresented = false
                }
            }
            .fullScreenCover(isPresented: $showing) {
                CameraPicker(onCapture: onCapture).ignoresSafeArea()
            }
            .alert("Camera access is off", isPresented: $refused) {
                Button("Open Settings") {
                    if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Allow Skwod to use the camera in Settings to take a photo here.")
            }
    }
}

extension View {
    /// The camera, permission-checked (see `CameraCapture`).
    func cameraCapture(isPresented: Binding<Bool>, onCapture: @escaping (Data) -> Void) -> some View {
        modifier(CameraCapture(isPresented: isPresented, onCapture: onCapture))
    }

    /// The system photo picker, presented directly (no wrapper sheet: that showed an empty
    /// screen until its invisible button was tapped). Photos go to `onImage`; with `onMovie`,
    /// videos are offered too and arrive as a file this app owns (`PickedMovie`).
    func libraryPicker(isPresented: Binding<Bool>, preparing: Binding<Bool> = .constant(false), onImage: @escaping (Data) -> Void,
                       onMovie: ((URL) -> Void)? = nil, onFailure: @escaping (String) -> Void = { _ in }) -> some View {
        modifier(LibraryPickerModifier(isPresented: isPresented, preparing: preparing, onImage: onImage, onMovie: onMovie, onFailure: onFailure))
    }
}

private struct LibraryPickerModifier: ViewModifier {
    @Binding var isPresented: Bool
    /// On while a picked item is being read (a video is copied without its location first).
    @Binding var preparing: Bool
    var onImage: (Data) -> Void
    var onMovie: ((URL) -> Void)?
    var onFailure: (String) -> Void
    @State private var selection: PhotosPickerItem?

    func body(content: Content) -> some View {
        content
            .photosPicker(isPresented: $isPresented, selection: $selection,
                          matching: onMovie == nil ? .images : .any(of: [.images, .videos]),
                          photoLibrary: .shared())
            .onChange(of: selection) { _, item in
                guard let item else { return }
                selection = nil
                Task { @MainActor in await deliver(item) }
            }
    }

    @MainActor private func deliver(_ item: PhotosPickerItem) async {
        preparing = true
        defer { preparing = false }
        switch PickedMediaRoute.route(contentTypes: item.supportedContentTypes, moviesAllowed: onMovie != nil) {
        case .image:
            if let data = try? await item.loadTransferable(type: Data.self) { onImage(data) }
            else { onFailure("Couldn't read that photo.") }
        case .movie:
            do {
                if let movie = try await item.loadTransferable(type: PickedMovie.self) { onMovie?(movie.url) }
                else { onFailure("Couldn't read that video.") }
            } catch {
                onFailure((error as? AttachmentError)?.errorDescription ?? "Couldn't read that video.")
            }
        case .unsupported:
            onFailure("That item can't be sent here.")
        }
    }
}

/// A video from the photo library, as a file this app owns: re-written (no re-encoding) with no
/// metadata at all (`StreamedUpload.stagePickedMovie`, `VideoScrub`), into the upload staging
/// area, where the send removes it once it is encrypted.
struct PickedMovie: Transferable {
    let url: URL

    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(importedContentType: .movie) { received in
            Self(url: try await StreamedUpload.stagePickedMovie(received.file))
        }
    }
}
#endif
