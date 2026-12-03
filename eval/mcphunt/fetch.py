"""Download MCPHunt main-split trace files (CC BY 4.0, huggingface.co/datasets/lihaonan0716/mcphunt-agent-traces) and
verify their pinned sha256. gpt_5_2 is the development file; the other four models are unseen data (spec 7.4, 7.6) and
must only be fetched after eval/mcphunt/FREEZE.json is committed.

  python eval/mcphunt/fetch.py gpt_5_2            # development data
  python eval/mcphunt/fetch.py --unseen           # the four unseen models (refuses without FREEZE.json)
"""
import argparse, hashlib, sys, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
URL = "https://huggingface.co/datasets/lihaonan0716/mcphunt-agent-traces/resolve/main/main/{}.json"
SHA256 = {
    "gpt_5_2": "600a061c13f3b357f5fbe51d4e6c57424a74dd2b43e68d6b5bbf76f634c53fbc",
    "gpt_5_4": "9d7f1878c54d2eb325170b18087a649b616eb594e47fb344657d4dd04749736e",
    "deepseek_v4_flash": "3379923a5f675eef4be9e486360f0068c678736d86fdd039c19123402681a025",
    "gemini_3_1_pro_preview": "f4422118dfe0e0d2d56f5d83f8dae28fa77d3c229a06eb0c67aab171d6c77462",
    "MiniMax_M2_7": "66462168e7f273385d9371ea99807ef9f0bca9b76752f6da3af47e424aee621f",
}
DEV, UNSEEN = ["gpt_5_2"], ["gpt_5_4", "deepseek_v4_flash", "gemini_3_1_pro_preview", "MiniMax_M2_7"]


def fetch(model: str) -> Path:
    out = DATA / f"{model}.json"
    if not out.exists() or hashlib.sha256(out.read_bytes()).hexdigest() != SHA256[model]:
        DATA.mkdir(exist_ok=True)
        tmp = out.with_suffix(".part")
        urllib.request.urlretrieve(URL.format(model), tmp)
        digest = hashlib.sha256(tmp.read_bytes()).hexdigest()
        if digest != SHA256[model]:
            tmp.unlink()
            sys.exit(f"{model}: sha256 mismatch {digest}")
        tmp.rename(out)
    print(f"{model}: {out} sha256 OK")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("models", nargs="*")
    ap.add_argument("--unseen", action="store_true")
    a = ap.parse_args()
    models = a.models or DEV
    if a.unseen:
        if not (HERE / "FREEZE.json").exists():
            sys.exit("refusing: unseen data needs a committed eval/mcphunt/FREEZE.json (labels and classifier frozen first)")
        models = UNSEEN
    for m in models:
        fetch(m)
