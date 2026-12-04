# Backend

This directory contains the Rust CLI (`sage-rust/`) and the Homebrew formula (`Formula/`).

## Build from source

```cmd
cd backend/sage-rust
cargo build --release
```

Or from the repo root using the install script:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install.ps1 -FromSource
```

See `sage-rust/README.md` for full CLI documentation.
