# Basic Password Manager

## Description

Basic password management tool for storing and retrieving encrypted passwords.

The desktop window is the default. A localhost web UI is optional. Both use the same vault file (`neddih.txt` on Windows, `.neddih.txt` on macOS and Linux) next to the executable. The on-disk format is unchanged.

## Features

- desktop window that hides password values
- optional web UI on `127.0.0.1`, opened from **Tools → Web UI** or with `--web`
- add, edit, delete, and search for passwords
- copy a value by clicking its row in the desktop window, or with Reveal and Copy in the web UI
- import a text file of passwords
- change the master password (the previous vault file is kept, with a timestamp)
- encryption using AES, with a key derived from the master password

## Download

Prebuilt executables are on the [Releases](https://github.com/ColeBallard/basic-password-manager/releases) page.

- Every push to `main` publishes a normal GitHub Release tagged `v<version>-build.<run>`. `<version>` is the `version` in `Cargo.toml` (currently `0.1.0`), and `<run>` is the GitHub Actions run number. The release is marked Latest and is not a prerelease. Windows, Linux, and macOS binaries are attached.
- A pushed version tag (`v*`, such as `v1.2.3`) publishes a release for that tag, also marked Latest, with the same binaries.
- Pull requests only upload binaries as workflow artifacts. Open the pull request's checks, select the Build run, and download the artifact. The Windows executable is `sdrowssap-windows-x86_64.exe` (the release build, with the application icon).

The program is named `sdrowssap` (`sdrowssap.exe` on Windows).

## Requirements

[Rust](https://www.rust-lang.org/tools/install) **1.88** or newer. `rust-toolchain.toml` pins 1.88.0, which `rustup` will install for this project. egui 0.33 needs that toolchain.

## Usage

1. Clone the repository.

```shell
git clone https://github.com/ColeBallard/basic-password-manager.git
```

2. Build the app.

```shell
cargo build --release
```

3. Run the desktop window.

```shell
cargo run --release
```

Or run the built executable:

Windows:

```shell
.\target\release\sdrowssap.exe
```

macOS/Linux:

```shell
./target/release/sdrowssap
```

4. Enter a master password and press Go. Import a text file first if you already have one.

### Web UI

Serve the same vault in a browser instead of opening the desktop window:

```shell
cargo run --release -- --web
```

From a built executable:

```shell
sdrowssap --web
```

Windows:

```shell
sdrowssap.exe --web
```

While the desktop window is open, choose **Tools → Web UI**. That serves the vault from the same process and opens your browser. Closing the window stops that server.

`--help` prints the flags.

The program listens on `127.0.0.1` and port `0`, so the operating system picks a free port. It prints the full URL to the console and opens it when a browser is available:

```text
Web UI: http://127.0.0.1:<port>/s/<token>/
```

`<token>` is a random value created for that process. Pages and API calls have to use that path. The browser session still asks for the master password before it shows the vault. Logout, Ctrl-C, and closing the desktop app clear the decrypted passwords and the encryption key from memory.

The web UI can unlock, search, add, edit, delete, reveal, copy, and change the master password.

### Security

- The server binds only to `127.0.0.1`, never to all interfaces.
- A random per-process token is part of the URL. Requests without it are rejected, so another website cannot call the API just because it knows the port.
- `Host`, `Origin`, and `Sec-Fetch-Site` are checked. That blocks DNS rebinding and cross-site browser requests. Mutations require a matching `Origin`.
- Request bodies are not written to the log. The console line with the URL is the one place the token is printed, so you can open the page.
- Logout and shutdown clear decrypted entries and the key.
- Traffic is HTTP because it never leaves this computer. Do not tunnel the port or share the URL. Anyone who can open that URL can try the master password.
- The desktop window and a **Tools → Web UI** session share memory, so edits show up in both. A separate `sdrowssap --web` process has its own memory and its own copy of the file. Editing in two processes at once can overwrite changes. Use one at a time.

## Import Text File

To use the Import feature:

1. Create a text file that contains all of your passwords in the following schema:

```text
service
attribute - value

service
attribute - value
attribute - value
attribute - value

service
attribute - value
attribute - value
```

2. Ensure that between each attribute and value is a dash with spaces around it and between each service group is a new line.

3. Save the text file, then run `sdrowssap` (or `sdrowssap.exe` on Windows).

4. Press the Import button and select your password text file.

5. Enter a master password in the text box and press Go.

6. In the text box above the Search button, type in the service you want to find and press the Search button.

7. To copy the value to your clipboard, click the row where the attribute and value is at.

## Tests

```shell
cargo test
```

## Future Features

- button to let user see password values instead of masking them in the desktop window
- button to let user export into a decrypted text file
- more advanced searching
  - possibly search by attribute name
- sort by date
- ensuring uniform font for all text input
- better ui
  - better button layout and space usage
  - might experiment with using toolbar for all buttons

## Contribution

If you have an idea or want to report a bug, please create an issue.

## **[Contact](https://github.com/ColeBallard/coleballard.github.io/blob/main/README.md)**
