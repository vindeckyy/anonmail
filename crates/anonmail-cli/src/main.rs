#[tokio::main]
async fn main() -> anyhow::Result<()> {
    anonmail_cli::run_cli().await
}
