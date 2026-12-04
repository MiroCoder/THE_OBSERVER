from collections import Counter


def analyze(memory: list[str]) -> tuple[str, float]:
    leader, count = Counter(memory).most_common(1)[0]
    perc = count / len(memory) * 100
    return leader, perc


def main():
    memory = []

    print("OBSERVER > System online.")

    while True:
        predict = None

        if len(memory) >= 5:
            predict, frequency = analyze(memory)

            print("OBSERVER > Pattern detected.")
            print(f"OBSERVER > I predict: {predict}")
            print(f"OBSERVER > Frequency: {frequency:.1f}%")

        action = input("YOU > ").strip().lower()

        if action == "exit":
            print("OBSERVER > Shutting down.")
            break

        if predict is not None:
            if action == predict:
                print("OBSERVER > Prediction correct.")
            else:
                print("OBSERVER > Prediction incorrect.")
                print("OBSERVER > Behavioral model updated.")

        memory.append(action)

        print("OBSERVER > Action recorded.")
        print(f"OBSERVER > Memory size: {len(memory)}")


if __name__ == "__main__":
    main()