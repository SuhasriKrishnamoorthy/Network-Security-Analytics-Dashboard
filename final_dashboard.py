import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt

data = pd.read_csv('cvss_data.csv')
st.title("Network Security Dashboard")
st.metric("Total Attacks", len(data))
st.metric("Critical Threats", len(data[data['CVSS Level'] == 'CRITICAL']))
st.metric("Avg CVSS Score", str(round(data['CVSS Score'].mean(), 1)) + "/10")

fig, ax = plt.subplots()
data['Attack Type'].value_counts().plot(kind='bar', ax=ax)
st.pyplot(fig)

fig2, ax2 = plt.subplots()
data['CVSS Level'].value_counts().plot(kind='bar', color=['red','orange','yellow','green'], ax=ax2)
st.pyplot(fig2)

st.dataframe(data[['Attack Type','CVSS Score','CVSS Level']].head(20))