import json
import os
from datetime import datetime

BRAIN_FILE = "brain.json"


def load_brain():
    if os.path.exists(BRAIN_FILE):
        with open(BRAIN_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"entries": [], "logs": []}


def save_brain(brain):
    with open(BRAIN_FILE, "w", encoding="utf-8") as f:
        json.dump(brain, f, ensure_ascii=False, indent=2)


def record_remote_run(brain, note="Remote workflow execution"):
    brain.setdefault("logs", []).append({
        "note": note,
        "timestamp": datetime.now().isoformat(),
    })
    brain["logs"] = brain["logs"][-50:]


def main():
    brain = load_brain()
    brain.setdefault("entries", [])

    teach_q = os.getenv("TEACH_Q", "").strip()
    teach_a = os.getenv("TEACH_A", "").strip()
    run_note = os.getenv("RUN_NOTE", "Executed remotely").strip()

    if teach_q and teach_a:
        brain["entries"].append({
            "question": teach_q,
            "answer": teach_a,
            "learned_at": datetime.now().isoformat(),
        })
        print(f"Learned new entry for: {teach_q}")
    else:
        print("No new Q&A input provided in this run.")

    record_remote_run(brain, note=run_note)
    save_brain(brain)
    print(f"Brain saved. Total entries: {len(brain['entries'])}")


if __name__ == "__main__":
    main()
  
