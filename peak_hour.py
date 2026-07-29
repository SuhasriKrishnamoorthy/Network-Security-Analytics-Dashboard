import pandas as pd
df=pd.read_csv('cybersecurity_attacks.csv')
df['Timestamp'] = pd.to_datetime(df['Timestamp'])
df['Hour'] = df['Timestamp'].dt.hour
peak = df.groupby('Hour')['Attack Type'].count()
worst_hour = peak.idxmax()
print(f"Most attacks happen at hour: {worst_hour}:00")
