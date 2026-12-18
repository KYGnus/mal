
from pathlib import Path
from huggingface_hub import snapshot_download

# IOCman root directory
APP_DIR = Path(__file__).resolve().parent

# All model files stay inside IOCman
MODEL_DIR = APP_DIR / "models" / "huggingface"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

MODELS = {
    "bart-large-mnli": "facebook/bart-large-mnli",
    "malware-url-detect": "elftsdmr/malware-url-detect",
}


def download_model(name, repo_id):
    destination = MODEL_DIR / name

    print(f"\nDownloading: {repo_id}")
    print(f"Destination: {destination}")

    try:
        snapshot_download(
            repo_id=repo_id,
            local_dir=str(destination),
        )
        print(f"[OK] {name} downloaded successfully")

    except Exception as error:
        print(f"[ERROR] Could not download {name}: {error}")


if __name__ == "__main__":
    print("IOCman Model Downloader")
    print(f"Model directory: {MODEL_DIR}")

    for name, repo_id in MODELS.items():
        download_model(name, repo_id)

    print("\nDownload process finished.")

