import XCTest
import AVFoundation
import UniformTypeIdentifiers

/// Build 55: a raw MP3, FLAC or WAV renamed to something that is not audio (`.pdf`, `.bin`) is
/// sniffed by its content and goes through the audio scrub (AAC, `audio-<now>.m4a`) — never as a
/// file with its tags. Real (tiny) files, each tagged with a title and an artist.
final class RawAudioSniffTests: XCTestCase {
    private var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appendingPathComponent("raw-audio-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDown() { try? FileManager.default.removeItem(at: dir) }

    private static let secrets = ["SecretSongTitle", "SecretArtistName"]

    /// ID3v2.3 (title, artist) + MPEG 2.5 layer III frames.
    private static let taggedMP3 =
        "SUQzAwAAAAAAWlRJVDIAAAARAAAAU2VjcmV0U29uZ1RpdGxlAFRQRTEAAAASAAAAU2VjcmV0QXJ0aXN0TmFtZQBUU1NFAAAA" +
        "DwAAAExhdmY2Mi4xMi4xMDIAAAAAAAAAAAAAAP/jOMAAAAAAAAAAAABJbmZvAAAADwAAAAkAAANgAFVVVVVVVVVVVVVVampq" +
        "ampqampqamqAgICAgICAgICAgJWVlZWVlZWVlZWVqqqqqqqqqqqqqqrAwMDAwMDAwMDAwNXV1dXV1dXV1dXV6urq6urq6urq" +
        "6ur//////////////wAAAABMYXZjNjIuMjgAAAAAAAAAAAAAAAAkAmAAAAAAAAADYFQHxwcAAAAAAAAAAAAAAAAAAAAAAAAA" +
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP/jGMQACviOxblDAAKqBSi20B3d3dz+IiIn7u7v/9cDAwNzUEDiIPg+/BB1" +
        "3+GOA36Qxy7+c6fd0iaHOFnEN/xlRCUcoQt/g//jGMQPEJlCkAGUUABvB+oHuQAZcRJwD4mA5kdYHeph74BoAkAqKwiguv/y" +
        "EeiqRD4fGm//+QoDQlCQNf+JToNVtAAFsgtk1f/jGMQHDcCeclnVAAL2//1GRFjYhwXSBs0BgESAYZ6QGOhAAcIgyMO8myIl" +
        "051v9H+3/f//7fv9X///r+kgf//99VpF7TAgjP/jGMQLDbCmNCgGvEaJI0CU49gwwBSzbdoLM9AP8wnQQjAyALKAClE0TlSs" +
        "Ow/6f///////////pSAACDT/X//CBua8HrYoAv/jGMQPDmimPZA+fGBc8JDCbC/NcRiMzNQlTCEAmMC8A8wEACAIAAiewxw8" +
        "f///+/////9P//9S///5O3qXQOATAhMCmwMhwf/jGMQQClimNAAG/EQj0GEB0QYHIwBIDqFgLgCAeGABkQAibLUb9RQABRBL" +
        "QP9//9AmDUgYuQUKBgcJgYdIoHCWmBrYPBqgc//jGMQhDIimcllVAAJGTJs2QMPv//t//q/+z7vX9CoAJQBioBBBBf5cLjFz" +
        "/EoEQD0AuEl8DmHxP8jAN7EFgJwQkAySU1//AP/jGMQpFrmaqbGUgAIUAfE/ibwy2OP/bbaUyDm50i5usv///5uiXzcFw8D/" +
        "/4DDwPgM0T//xpom40l3//6LkTtXLdgAP/2Zl//jGMQJDPC20bnDCAP+MzKXGDMzcZmbVQJv1VQEKf0FBgrwUFCn+Cgx39BQ" +
        "ob4KDBT/BQob/kgpTEFNRTMuMTAxVVVVVVVVVQ=="
    /// MPEG audio frames only: no tag, no Xing header.
    private static let bareMP3 =
        "/+MYxAAK+I7FuUMAAqoFKLbQHd3d3P4iIifu7u//1wMDA3NQQOIg+D78EHXf4Y4DfpDHLv5zp93SJoc4WcQ3/GVEJRyhC3+D" +
        "/+MYxA8QmUKQAZRQAG8H6ge5ABlxEnAPiYDmR1gd6mHvgGgCQCorCKC6//IR6KpEPh8ab//5CgNCUJA1/4lOg1W0AAWyC2TV" +
        "/+MYxAcNwJ5yWdUAAvb//UZEWNiHBdIGzQGARIBhnpAY6EABwiDIw7ybIiXTnW/0f7f9///t+/1f//+v6SB///31WkXtMCCM" +
        "/+MYxAsNsKY0KAa8RokjQJTj2DDAFLNt2gsz0A/zCdBCMDIAsoAKUTROVKw7D/p///////////+lIAAINP9f/8IG5rwetigC" +
        "/+MYxA8OaKY9kD58YFzwkMJsL81xGIzM1CVMIQCYwLwDzAQAIAgACJ7DHDx////7/////0///1L///k7epdA4BMCEwKbAyHB" +
        "/+MYxBAKWKY0AAb8RCPQYQHRBgcjAEgOoWAuAIB4YAGRACJstRv1FAAFEEtA/3//0CYNSBi5BQoGBwmBh0igcJaYGtg8GqBz" +
        "/+MYxCEMiKZyWVUAAkZMmzZAw+//+3/+r/7Pu9f0KgAlAGKgEEEF/lwuMXP8SgRAPQC4SXwOYfE/yMA3sQWAnBCQDJJTX/8A" +
        "/+MYxCkWuZqpsZSAAhQB8T+JvDLY4/9ttpTIObnSLm6y////m6JfNwXDwP//gMPA+AzRP//GmibjSXf//ouRO1ct2AA//ZmX" +
        "/+MYxAkM8LbRucMIA/4zMpcYMzNxmZtVAm/VVAQp/QUGCvBQUKf4KDHf0FChvgoMFP8FChv+SClMQU1FMy4xMDFVVVVVVVVV"
    /// FLAC with a VORBIS_COMMENT block (title, artist).
    private static let taggedFLAC =
        "ZkxhQwAAACICQAJAAADgAAELAfQA8AAABkDaaaS6/ekgKZ+4YrBPweP9hAAAYg0AAABMYXZmNjIuMTIuMTAyAwAAABUAAAB0" +
        "aXRsZT1TZWNyZXRTb25nVGl0bGUXAAAAYXJ0aXN0PVNlY3JldEFydGlzdE5hbWUVAAAAZW5jb2Rlcj1MYXZmNjIuMTIuMTAy" +
        "//gkCADKTgAABWsKMg3FD7YPzQ4FCpTmMRKHUqkrIBlazeoC+H2vgDZUosIxYhhGpRYTEtFlpZaUkkWWWqTCMWULJRGEallp" +
        "RUpYjKotEwtFpSyMJkwRhSlkYnFZZUWVKqyyykoRhMtMuWEYUosqWlKJhaSysRlZUosIxYhhGpRYTEtFlpZaUkkWWWqTCMWU" +
        "LJRGEallpRUpYjKotEwtFpSyMJkwRhSlkYnFZZUWVKqyyykoRhMtMuWEYUosqWlKJhaSysRlZUosIxYhhGpRYTEtFlpZaUkk" +
        "WWWqTCMWULJRGEallpRUpYjKotEwtFpSyMJkwRhSlkYnFZZUWVKqyyykoRhMtMuWwPD/+CQIAc1O8YfwE/CB8sX2mfuJAQEG" +
        "WuYymIVkiyeWwKqOfWJmPicAJWtLSJhUSZJiNLJRRYjFEMJyosJiJoTWkypSUiylKkwjFKFksjCcli0UVFWI0uFwmFRctZMJ" +
        "rBGJSWRieKYoqFpSpWWpSUIwmpMuLCMSomVrS0iYVEmSYjSyUUWIxRDCcqLCYiaE1pMqUlIspSpMIxShZLIwnJYtFFRViNLh" +
        "cJhUXLWTCawRiUlkYnimKKhaUqVlqUlCMJqTLiwjEqJla0tImFRJkmI0slFFiMUQwnKiwmImhNaTKlJSLKUqTCMUoWSyMJyW" +
        "LRRUVYjS4XCYVFy1kwmsEYlJZGJ4piioWlKkten/+HQIAgG/Yk4MVAglAwD9gPhM9AHxIfAD5ZlSvgRlo24A8150IgY+nYAp" +
        "QjBGLJlpYQwtRZUtUomFpFlYjKlJRYQwsQwRlKWEYVostWWqSUWWWqTCGEyxZURgjKWWlFJSxGVZaJhaUqWRgjJghhalEYRo" +
        "rLKRZSVSyyykoRgjFky0sIYWosqWqUTC0iysRlSkosIYWIYIylLCMK0WWrLVJKLLLVJhDCZYsqIwRlLLSikpYjKstEwtKVLI" +
        "wRkwQwtSiMI0VllIspKpZZZSUIwRiyZaWEMLUWVLVKJhaQB/Qg=="
    /// RIFF/WAVE with a LIST/INFO chunk (title, artist).
    private static let taggedWAV =
        "UklGRpgDAABXQVZFZm10IBAAAAABAAEAQB8AAEAfAAABAAgATElTVEwAAABJTkZPSUFSVBEAAABTZWNyZXRBcnRpc3ROYW1l" +
        "AABJTkFNEAAAAFNlY3JldFNvbmdUaXRsZQBJU0ZUDgAAAExhdmY2Mi4xMi4xMDIAZGF0YSADAACAhYqNj4+OioWAe3ZycHBx" +
        "dXl+hImNj4+Oi4aBfHdzcHBxdHh9g4iMj4+OjIeCfXdzcHBwc3d9goeLjo+PjIiDfXh0cXBwc3d8gYaLjo+PjYmEfnl1cXBw" +
        "cnZ7gIWKjo+PjYqFgHp1cnBwcXV6f4SJjY+PjoqGgXt2cnBwcXR5foOIjI+PjouHgnx3c3BwcXR4fYKIjI+Pj4yIg314dHFw" +
        "cHN3fIKHi46Pj4yIg355dHFwcHJ2e4GGio6Pj42JhH96dXFwcHJ1eoCFio2Pj46KhYB7dnJwcHF1eX6EiY2Pj46LhoF8d3Nw" +
        "cHF0eH2DiIyPj46Mh4J9d3NwcHBzd32Ch4uOj4+MiIN9eHRxcHBzd3yBhouOj4+NiYR+eXVxcHBydnuAhYqOj4+NioWAenVy" +
        "cHBxdXp/hImNj4+OioaBe3ZycHBxdHl+g4iMj4+Oi4eCfHdzcHBxdHh9goiMj4+PjIiDfXh0cXBwc3d8goeLjo+PjIiDfnl0" +
        "cXBwcnZ7gYaKjo+PjYmEf3p1cXBwcnV6gIWKjY+PjoqFgHt2cnBwcXV5foSJjY+PjouGgXx3c3BwcXR4fYOIjI+PjoyHgn13" +
        "c3BwcHN3fYKHi46Pj4yIg314dHFwcHN3fIGGi46Pj42JhH55dXFwcHJ2e4CFio6Pj42KhYB6dXJwcHF1en+EiY2Pj46KhoF7" +
        "dnJwcHF0eX6DiIyPj46Lh4J8d3NwcHF0eH2CiIyPj4+MiIN9eHRxcHBzd3yCh4uOj4+MiIN+eXRxcHBydnuBhoqOj4+NiYR/" +
        "enVxcHBydXqAhYqNj4+OioWAe3ZycHBxdXl+hImNj4+Oi4aBfHdzcHBxdHh9g4iMj4+OjIeCfXdzcHBwc3d9goeLjo+PjIiD" +
        "fXh0cXBwc3d8gYaLjo+PjYmEfnl1cXBwcnZ7gIWKjo+PjYqFgHp1cnBwcXV6f4SJjY+PjoqGgXt2cnBwcXR5foOIjI+PjouH" +
        "gnx3c3BwcXR4fYKIjI+Pj4yIg314dHFwcHN3fIKHi46Pj4yIg355dHFwcHJ2e4GGio6Pj42JhH96dXFwcHJ1eg=="

    /// Untagged MP3s at the sample rates the AAC encoder is picky about (22.05 kHz stereo,
    /// 11.025 kHz mono): resampled, not refused.
    private static let mp3At22k =
        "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" +
        "lLSmAQgGRss5rWe8IJDV7QLPWEUyvVXW3Xr6Oj6uXc/4sb5tV2EmQriOGKRZY50qcjliBxyvHBQ00yeQpr0bWAeeO35QRKW2" +
        "guFzrDhLb3c64aeY9BQRA60HDckwC2vMonI4YJ1FFExBTUUzLjEwMaqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq" +
        "qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqr/84JkuQ680w65f0UyAAADSAAAAACqqqqqqqqqqqqqqqqqqqqqqqqqgdqa6Z/9" +
        "6xjxlSrrlZ0mMYAYAOmh3E0QGAgUunVi1nqmrdCNTpW6v16Z6tY+tf2b19HRlMNtvt+4OKrYacAhos4Ui4q8SRFfsSgdaoLH" +
        "d7Raw3+F6FAXrMJPADFBZJA+1zM/ZfNVTEFNRTMuMTAxVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV" +
        "VVVVVVVVVVVVVVVVVQlaX+v1uv/zgmSpDKzNFHpz4iQAAANIAAAAAM8JgSoP8X+UBLImAQgHhsWZ5CesQHDVrQLPWEp9Knnk" +
        "Df5e8yb/45nyqRRg4xnKUR4WQuQyFNkGWn/PT/9aWpZ9WFS5P/LI/6XCOPL/bntaj8JPSZExkWZz4X34clv3mUsyyynlwvc6" +
        "hF+XhtMhryGuMfJr+jL/ehVMQU1FMy4xMDFVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV" +
        "VVVVVXLftWwuYYAo//OCZMIPycMOKX9DMoAAA0gAAAAAAMEIBOYEUDnmADAhpg3oL6YSoGMGF1ARprXxsQYXiAzmDKAxRgdA" +
        "EsYEQAfGATgIpWAIlgABCABtUkU1/OcXsr9nN3ev8rPa4zsx0sgALtlkbVl2UNGP0qQrWcuEa9+piV+bajMqf3yftdSxIfQl" +
        "ynTVWElLYpiaFWDZJpvNbtJmIAQw8cDxjwImURorc2MMJJqnXBAlNJUVmDsnhg0YXAJ0xWmCxxBjZQF2qR9zPeCpoEE1qsGF" +
        "sgeQwjj/84JkxBAIfQ4Ar4gAAAADSAFAAADnBOAZgUPtirx51IQeRZ4mArk3n32p4KrRZlivIvLDNqGHzEhBDBkr7uY8qupK" +
        "7dSrF6Nc6IiA9PpNVeyK0pwmaXChxxl8LsW5fU5mjaqkmkqul44C91cMl/ev1l+stYc7he7zm//a1m1VKyJsLSW4Mrht1HHf" +
        "p1f1/////7////////////no1KaCVTcoqT8snZdZjMqu///lRGSD4bBkUEhEMBxMQU1FMy4xMDFVVVVVVVVVVVVVVVVVVf/z" +
        "gmT/HQFtMj/OZAAAAANIAYAAAFVVVVVVVVVVVVVVVVVVVVVVVVVVVcEiAdgbyFhDQFkOVWCPAmQCEE6jAqgFoOowQUpYj9Om" +
        "IfxpKKGnQSBINPIRSSrCqAWDTyEUkqQqZlK1UMaWBUNawVLB0SgU6DQ8NgqoOrxKo8DSw0WUe6VnVesFVB0rg0s7+hVMQU1F" +
        "My4xMDFVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV//OCZKcMaGzK" +
        "AeekAAAAA0gBwAAAVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV" +
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV" +
        "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVU="
    private static let mp3At11k =
        "SUQzBAAAAAAAI1RTU0UAAAAPAAADTGF2ZjYyLjEyLjEwMgAAAAAAAAAAAAAA/+NAwAAAAAAAAAAAAEluZm8AAAAPAAAACAAA" +
        "BBQATExMTExMTExMTExMZmZmZmZmZmZmZmZmf39/f39/f39/f39/f5mZmZmZmZmZmZmZmbOzs7Ozs7Ozs7Ozs7PMzMzMzMzM" +
        "zMzMzMzm5ubm5ubm5ubm5ubm////////////////AAAAAExhdmM2Mi4yOAAAAAAAAAAAAAAAACQC1AAAAAAAAAQU1omKFAAA" +
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAP/jIMQAElACzb9BCAKqoBOXbbYfg+D4Pn4IAgGCkoCAIGVg" +
        "+B34IOwffzlHn+U8P8o7h/lPf0e/////B8HwfB8HAQBAEAwD4Pg+D4EBAEAQgcHwfoUGFYEAAAQIBgKBgKBgAAJ8I14V/+Mi" +
        "xBEY6Zqdv42gACE98S0El8UMBrQgBTEU0DAXQ+cUkBmpAXKGOFlC5iZ/xQIhUhw5wy3/jki5RWpDhzhlv/zEipFTIvF4x//y" +
        "6TJkXi8Yl0upf8GhKEgaEp3/8GiqhlUAAErssLTn/+MgxAkUyII+/97AAH9f++f/P//aUuppyDoAAHCoCxgWhHGJ6OEYwslx" +
        "qADamLYFmBgJDARAwOwWGGcyg0KCi+lfo0nner2N+/7qe////rZ//+3///u1Vb7e/pmhEyIjGhjgC5EDFWD/4yLEEBT6qhgA" +
        "p8TEwIFzsM/kA6DAJwCkwAIAGLvrHZI64wALFYAL+n6bW/7f///6dEt/6rzp+/or+2/9f97/7Ub8b3POP+/3zmxVi/zqP9b/" +
        "t2TLhEyIi0hfgA0uBlMxgVb/0aiACBH/4yDEGBYh7hQAp8TEgHIBiYAQAFFp1B1cOOKAEhWAE/+9/5W/+37U/Wn/p9Et3und" +
        "ez6RFHf3U2kr3qQciu7vX/01dRCcWy6cX6FUWuq6v////////9DmYAaAFmAGgCIAARjAdQA8wP/jIsQaFuiKIAtf0ABKAeDA" +
        "0gbIwoQIcMFFTbDNHAeUwHQG2MGEA6jAiADIzEo61gSyBUYrVX729C0f10fyyff+rnf9//s32//1bN/9v0UACMKlAbC4XCQW" +
        "gYAADYzJk0yJiC4gMeyugP/jIMQaGvkiql+Q0AAGwYXioKlkwRnZprIYLT2MCAQW//961TyNdYIAp+IDmlf//9qxfpLCgzps" +
        "qkbs////0lj7G88oZopTLZrz5+EgoDZ7yAYRSdDQlEP/4iLAYesaUxbidHUzWYjm/+MixAkTqSYoAc94ADSVshzEGHqMpvG6" +
        "GpQpEk5LioYBzC3C5OiVC5FydqVDVCy7rXX8FOobGbVay1/rXda1r7Qn2sW3/iz7QiDvxKGxK6Jf8RVMQU1FMy4xMDFVVVVV" +
        "VVVVVVVVVVVV"

    private func file(_ b64: String, _ name: String) throws -> URL {
        let url = dir.appendingPathComponent(name)
        try XCTUnwrap(Data(base64Encoded: b64)).write(to: url)
        return url
    }

    private func contains(_ data: Data, _ s: String) -> Bool { data.range(of: Data(s.utf8)) != nil }

    func testSniffing() throws {
        func head(_ b64: String) throws -> Data { try XCTUnwrap(Data(base64Encoded: b64)) }
        XCTAssertEqual(MediaSniff.container(try head(Self.taggedMP3), fileSize: 10_000), .mpegAudio)
        XCTAssertEqual(MediaSniff.container(try head(Self.bareMP3), fileSize: 10_000), .mpegAudio)
        XCTAssertEqual(MediaSniff.container(try head(Self.taggedFLAC), fileSize: 10_000), .flac)
        XCTAssertEqual(MediaSniff.container(try head(Self.taggedWAV), fileSize: 10_000), .wave)
        // An ID3 tag in front of FLAC is FLAC.
        let id3 = Data([0x49, 0x44, 0x33, 3, 0, 0, 0, 0, 0, 4]) + Data([0, 0, 0, 0])
        XCTAssertEqual(MediaSniff.container(id3 + (try head(Self.taggedFLAC)), fileSize: 10_000), .flac)
        // Not audio: a UTF-16 text (byte-order mark FF FE), a lone frame header, plain text.
        let utf16 = Data([0xFF, 0xFE]) + "Hello, this is a note in UTF-16 with plenty of text in it.".data(using: .utf16LittleEndian)!
        XCTAssertNil(MediaSniff.container(utf16, fileSize: UInt64(utf16.count)))
        let bare = try head(Self.bareMP3)
        XCTAssertNil(MediaSniff.container(bare.prefix(4) + Data(repeating: 0x20, count: 200), fileSize: 204), "one header alone is not a stream")
        XCTAssertNil(MediaSniff.container(Data("ID3 is a tag format".utf8), fileSize: 19))
        XCTAssertNil(MediaSniff.container(Data(repeating: 0xFF, count: 600), fileSize: 600))
    }

    func testRenamedRawAudioIsScrubbedNotSentWithItsTags() async throws {
        for (b64, name) in [(Self.taggedMP3, "song.pdf"), (Self.bareMP3, "loop.bin"), (Self.taggedFLAC, "track.pdf"),
                            (Self.taggedWAV, "memo.dat"), (Self.taggedMP3, "noext"),
                            (Self.mp3At22k, "a.bin"), (Self.mp3At11k, "b.bin")] {
            let url = try file(b64, name)
            let declared = UTType(filenameExtension: (name as NSString).pathExtension)
            XCTAssertNotEqual(declared?.conforms(to: .audiovisualContent), true, name)
            let verdict = await MediaGate.classify(url, declared: declared)
            XCTAssertEqual(verdict, .audioOnly, name)
            let prepared = try await MediaGate.prepare(url, declared: declared, staging: dir, maxBytes: 100_000_000,
                                                       now: Date(timeIntervalSince1970: 1_700_000_000))
            let p = try XCTUnwrap(prepared, "\(name) must not go as a plain file")
            XCTAssertEqual(p.name, "audio-1700000000.m4a", name)
            XCTAssertEqual(p.type, .mpeg4Audio, name)
            XCTAssertFalse(p.isVideo, name)
            let after = try Data(contentsOf: p.url)
            for s in Self.secrets { XCTAssertFalse(contains(after, s), "\(name): \(s) survived") }
            let left = try await VideoScrub.leftover(p.url, expectVideo: false)
            XCTAssertEqual(left, [], name)
        }
    }

    /// Named for what it is, it is scrubbed the same way (by name, as before).
    func testNamedRawAudioIsScrubbed() async throws {
        for (b64, name) in [(Self.taggedMP3, "song.mp3"), (Self.taggedFLAC, "track.flac"), (Self.taggedWAV, "memo.wav")] {
            let url = try file(b64, name)
            let declared = UTType(filenameExtension: (name as NSString).pathExtension)
            let prepared = try await MediaGate.prepare(url, declared: declared, staging: dir, maxBytes: 100_000_000)
            let p = try XCTUnwrap(prepared, name)
            let after = try Data(contentsOf: p.url)
            for s in Self.secrets { XCTAssertFalse(contains(after, s), "\(name): \(s) survived") }
        }
    }

    /// Something that starts like an MP3 but is not one: refused, never sent as it is.
    func testUndecodableAudioIsRefused() async throws {
        var junk = Data([0x49, 0x44, 0x33, 3, 0, 0, 0, 0, 0, 0])
        junk.append(Data("SecretSongTitle and then nothing that decodes".utf8))
        let url = dir.appendingPathComponent("fake.pdf")
        try junk.write(to: url)
        do {
            _ = try await MediaGate.prepare(url, declared: .pdf, staging: dir, maxBytes: 100_000_000)
            XCTFail("refused, never sent with its tag")
        } catch {}
    }
}
