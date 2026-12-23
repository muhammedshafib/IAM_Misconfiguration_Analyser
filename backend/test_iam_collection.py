from pprint import pprint

from app.collector.iam_collector import IAMCollector

from app.collector.aws_connection import AWSConnectionError


def main():

    print("\n====================================")
    print(" AWS IAM MISCONFIGURATION ANALYZER")
    print(" IAM DATA COLLECTION TEST")
    print("====================================\n")

    try:

        collector = IAMCollector(
            profile_name="iam-analyzer"
        )

        print("[1] Connecting to AWS...")

        result = collector.collect_all()

        print("\n[2] AWS identity verified.")

        print("\n[3] IAM collection completed.")

        print("\n========== COLLECTION SUMMARY ==========")

        pprint(result["scan_metadata"])

        pprint(result["summary"])

        print("\n========== COLLECTION STATUS ==========")

        print("Users:", result["summary"]["total_users"])

        print("Roles:", result["summary"]["total_roles"])

        print("Groups:", result["summary"]["total_groups"])

        print(
            "Access Keys:",
            result["summary"]["total_access_keys"]
        )

        print(
            "Policies:",
            result["summary"]["total_policies"]
        )

        print("\nCollection completed successfully.")

    except AWSConnectionError as error:

        print("\nAWS CONNECTION ERROR:")
        print(str(error))

    except Exception as error:

        print("\nCOLLECTION FAILED:")
        print(type(error).__name__)
        print(str(error))


if __name__ == "__main__":
    main()