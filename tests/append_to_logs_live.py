import argparse
import time
import pathlib

def main(log_path: pathlib.Path, delay: float = 0.2) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.touch(exist_ok=True)

    lines = [
        "[2025-07-03 10:15:01] WARNING 7.7.7.7 FAILED_LOGIN user=admin\n",
        "[2025-07-03 10:15:15] WARNING 7.7.7.7 FAILED_LOGIN user=admin\n",
        "[2025-07-03 10:15:30] WARNING 7.7.7.7 FAILED_LOGIN user=admin\n",
    ]

    for line in lines:
        with log_path.open("a", encoding="utf-8", newline="") as f:
            f.write(line)
            f.flush()
        time.sleep(delay)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    # domyślnie zapisujemy w katalogu projektu: <repo>/test_logs.log
    default_path = pathlib.Path(__file__).resolve().parents[1] / "test_logs.log"
    parser.add_argument("--path", type=pathlib.Path, default=default_path,
                        help="Ścieżka do loga, do którego dopisywać")
    parser.add_argument("--delay", type=float, default=0.2,
                        help="Opóźnienie między liniami (sekundy)")
    args = parser.parse_args()
    main(args.path, args.delay)
