
from pathlib import Path
import argparse

from tracemind.event_loader import load_events
from tracemind.preprocessor import preprocess_events
from tracemind.analyser import analyse_events
from tracemind.evaluator import evaluate_event_detection


def main():

    parser = argparse.ArgumentParser(description="Run TraceMind behavioural security analysis.")
    parser.add_argument(
        "--dataset",
        default="data/raw/security_events.csv",
        help="CSV dataset path, relative to the project root unless absolute.",
    )
    args = parser.parse_args()
    project_dir = Path(__file__).resolve().parent
    data_path = Path(args.dataset)
    if not data_path.is_absolute():
        data_path = project_dir / data_path

    print("\n===================================")
    print("             TRACEMIND")
    print("   Behavioural Security Analytics")
    print("===================================\n")

    try:

        print("[1/5] Loading security events...")

        events = load_events(data_path)

        print(f"Loaded events: {len(events)}")

        print("\n[2/5] Preprocessing events...")

        processed_events, user_activity = (
            preprocess_events(events)
        )

        print(f"Processed events: {len(processed_events)}")
        print(f"Users analysed: {len(user_activity)}")

        duplicate_count = int(
            processed_events["potential_duplicate"].sum()
        )

        print(f"Potential duplicate records: {duplicate_count}")

        print("\n[3/5] Running behavioural detection...")

        alerts = analyse_events(processed_events)

        print(f"Consolidated alerts: {len(alerts)}")

        print("\n[4/5] Evaluating detection performance...")

        metrics = evaluate_event_detection(
            processed_events,
            alerts
        )

        print("\n[5/5] Analysis complete.")

        print("\n========== ALERT SUMMARY ==========")

        if not alerts:
            print("No alerts generated.")

        for alert in alerts:

            print(f"\nUser: {alert['user_id']}")
            print(f"Severity: {alert['severity']}")
            print(
                f"Detection count: {alert['detection_count']}"
            )

            for detection in alert["detections"]:

                print(
                    f"  - {detection['alert_type']}"
                )

                for key, value in detection.items():

                    if key not in [
                        "user_id",
                        "alert_type",
                        "severity"
                    ]:

                        print(f"      {key}: {value}")

        print("\n========== EVALUATION ==========")

        for metric, value in metrics.items():

            print(f"{metric}: {value}")

        print("\n===================================")
        print("       TRACEMIND FINISHED")
        print("===================================\n")

    except (FileNotFoundError, ValueError) as error:

        print(f"\nTraceMind error: {error}")


if __name__ == "__main__":
    main()
