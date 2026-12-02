<p align="center">
  <img src="assets/lithosphere-icon-rounded.png" alt="Lithosphere icon" width="128" height="128">
</p>

<h1 align="center">Lithosphere</h1>

<p align="center">
  <a href="#download"><img alt="Developer preview" src="assets/badges/developer-preview.svg"></a>
  <a href="#quickstart-macos"><img alt="macOS quickstart" src="assets/badges/macos.svg"></a>
</p>

Lithosphere is a native Rust decompiler for reverse engineering on Apple Silicon. It includes a Mac desktop app and a command-line interface that share the same project files. You can review pseudocode in the app, then use the same project with your names and types in CLI scripts or with a local agent over MCP.

Lithosphere is made by Matthew Williams at MantaWorks.

This is a developer preview. Coverage of architectures and code patterns is uneven, and some functions will decompile more completely than others.

## Download

The current version is [v0.1.0-preview.2](https://github.com/Mantaworks/lithosphere-releases/releases/tag/v0.1.0-preview.2).

`Lithosphere-0.1.0-preview.2-macos-arm64.zip` contains the desktop app and the CLI.

## Install

1. Download `Lithosphere-0.1.0-preview.2-macos-arm64.zip` and `SHA256SUMS.txt` from the release into the same directory.
2. Verify the download from that directory.

   ```sh
   shasum -a 256 -c SHA256SUMS.txt
   ```

3. Extract the ZIP and move `Lithosphere.app` to `/Applications`.
4. Open Lithosphere and choose **File > Open Binary or Project…**.

The app bundle is ad hoc signed. If macOS blocks the first launch, follow [Apple's guidance on safely opening apps on your Mac](https://support.apple.com/en-us/102445).

## Quickstart (macOS)

The CLI ships inside the app bundle.

```sh
LITHO=/Applications/Lithosphere.app/Contents/MacOS/lithosphere
"$LITHO" --version
```

This walkthrough uses a tiny C fixture. Compiling it requires Apple clang, which comes with the Xcode Command Line Tools.

```sh
cat > preview-add.c <<'C'
int preview_add(int a, int b) { return a + b; }
int main(void) { return preview_add(2, 3) == 5 ? 0 : 1; }
C
cc -O2 -o preview-add preview-add.c
```

Inspect the binary, find the function, and review it.

```sh
"$LITHO" info ./preview-add
"$LITHO" symbols ./preview-add --filter preview_add --limit 10
"$LITHO" review-function ./preview-add --symbol _preview_add --json
```

C symbols in Mach-O binaries usually carry a leading underscore, so `preview_add` in the source appears as `_preview_add` in the binary.

## Connect a local agent

Create a project and import the binary.

```sh
"$LITHO" project create demo.litho
"$LITHO" project import demo.litho ./preview-add --revision 0
```

Configure your MCP client to launch Lithosphere over stdio. Use absolute paths for the executable and the project.

```json
{
  "mcpServers": {
    "lithosphere": {
      "command": "/Applications/Lithosphere.app/Contents/MacOS/lithosphere",
      "args": ["serve", "/Users/you/demo.litho", "--protocol", "mcp"]
    }
  }
}
```

The server is read-only by default. To let the agent write analyst changes such as names and types, add `--write` to the `serve` arguments.

## Build from source

This source snapshot corresponds to preview.2.

Building the command-line tool requires stable Rust 1.95 or newer.

```sh
git clone https://github.com/Mantaworks/lithosphere-releases.git
cd lithosphere-releases
cargo build --locked -p lithosphere-cli
```

The CLI is written to `target/debug/lithosphere`.

You can also build the desktop app from source. It requires full Xcode and the pinned Rust 1.97.1 toolchain.

```sh
(cd desktop && DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer cargo build --locked)
```

The desktop app is written to `desktop/target/debug/lithosphere-desktop`.

## Third-party notices

The app bundle includes third-party notices in `Lithosphere.app/Contents/Resources/ThirdPartyNotices`. See also the [license texts](licenses/).
