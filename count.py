import pandas as pd

df = pd.read_csv("cybersecurity_attacks.csv")

attack_counts = df["Attack Type"].value_counts()

print("Total Records:", len(df))
print("Attack Counts:")
print("Total Attacks:", attack_counts.sum())
print()
print(attack_counts)