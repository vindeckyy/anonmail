fn main() {
    let _ = std::fs::create_dir_all("../../desktop/dist");
    tauri_build::build();
}
