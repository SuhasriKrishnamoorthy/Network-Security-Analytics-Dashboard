import pandas as pd
data = pd.read_csv('cybersecurity_attacks.csv')
attack_scores = {}
attack_scores['DDoS'] = 3.9
attack_scores['Malware'] = 3.9
attack_scores['Intrusion'] = 3.9
sev_scores = {}
sev_scores['High'] = 5.9
sev_scores['Medium'] = 3.6
sev_scores['Low'] = 1.4
proto_scores = {}
proto_scores['ICMP'] = 0.85
proto_scores['TCP'] = 0.62
proto_scores['UDP'] = 0.85
action_scores = {}
action_scores['Blocked'] = 0.2
action_scores['Allowed'] = 1.0
action_scores['Logged'] = 0.5
def find_attack_score(x):
    if x == 'DDoS':
        return 3.9
    elif x == 'Malware':
        return 3.9
    else:
        return 3.9

def find_sev_score(x):
    if x == 'High':
        return 5.9
    elif x == 'Medium':
        return 3.6
    else:
        return 1.4

def find_proto_score(x):
    if x == 'ICMP':
        return 0.85
    elif x == 'TCP':
        return 0.62
    else:
        return 0.85

def find_action_score(x):
    if x == 'Blocked':
        return 0.2
    elif x == 'Allowed':
        return 1.0
    else:
        return 0.5
data['attack_s'] = data['Attack Type'].apply(find_attack_score)
data['sev_s'] = data['Severity Level'].apply(find_sev_score)
data['proto_s'] = data['Protocol'].apply(find_proto_score)
data['action_s'] = data['Action Taken'].apply(find_action_score)
data['CVSS Score'] = data['attack_s'] * data['sev_s'] * data['proto_s'] * data['action_s']
data['CVSS Score'] = data['CVSS Score'].round(1)
max_val = float(data['CVSS Score'].max())
data['CVSS Score'] = (data['CVSS Score'] / max_val) * 10
data['CVSS Score'] = data['CVSS Score'].round(1)
def find_cvss_level(score):
    score = float(score)
    if score >= 9.0:
        return 'CRITICAL'
    elif score >= 7.0:
        return 'HIGH'
    elif score >= 4.0:
        return 'MEDIUM'
    else:
        return 'LOW'
data['CVSS Level'] = data['CVSS Score'].apply(find_cvss_level)
print("my cvss scoring results")
print("------------------------")
print(data[['Attack Type', 'Severity Level', 'Protocol', 'CVSS Score', 'CVSS Level']].head(10))
print(" ")
print("how many in each level:")
print(data['CVSS Level'].value_counts())
print(" ")
avg = data['CVSS Score'].mean()
print("average cvss score is:", round(avg, 1), "out of 10")
total_critical = len(data[data['CVSS Level'] == 'CRITICAL'])
print("total critical threats:", total_critical)
data.to_csv('cvss_data.csv', index=False)
print(" ")
print("saved to cvss_data.csv")