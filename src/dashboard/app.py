import sqlite3
import time
import pandas as pd
import plotly.express as px
import streamlit as st

DB = "netguard.db"
st.set_page_config(page_title="NetGuard AI", layout="wide")
st.title("NetGuard AI : détection d'intrusions réseau")

auto = st.sidebar.checkbox("Rafraîchir toutes les 5 s", value=True)
limit = st.sidebar.slider("Alertes affichées", 50, 2000, 500)

def load():
    try:
        con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
        df = pd.read_sql_query(
            "SELECT * FROM alerts ORDER BY ts DESC LIMIT ?", con, params=(limit,))
        con.close()
        return df
    except Exception as e:
        st.warning(f"Base non disponible : {e}")
        return pd.DataFrame()

df = load()
if df.empty:
    st.info("Aucune alerte pour l'instant. Lance live.py puis une attaque depuis Kali.")
else:
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Alertes", len(df))
    c2.metric("IP sources suspectes", df["src"].nunique())
    c3.metric("Type le plus fréquent", df["label"].value_counts().idxmax())
    c4.metric("Confiance moyenne", f"{df['confidence'].mean():.0%}")

    left, right = st.columns(2)
    by_type = df["label"].value_counts().reset_index()
    by_type.columns = ["Type", "Alertes"]
    left.plotly_chart(px.bar(by_type, x="Type", y="Alertes", title="Alertes par type"),
                      use_container_width=True)
    top = df["src"].value_counts().head(10).reset_index()
    top.columns = ["IP source", "Alertes"]
    right.plotly_chart(px.bar(top, x="Alertes", y="IP source", orientation="h",
                              title="Top IP suspectes"), use_container_width=True)

    df["ts"] = pd.to_datetime(df["ts"])
    timeline = df.set_index("ts").resample("10s").size().reset_index(name="Alertes")
    st.plotly_chart(px.line(timeline, x="ts", y="Alertes", title="Alertes dans le temps"),
                    use_container_width=True)

    st.subheader("Dernières alertes")
    st.dataframe(df, use_container_width=True)
    st.download_button("Exporter en CSV", df.to_csv(index=False), "alertes.csv", "text/csv")

if auto:
    time.sleep(5)
    st.rerun()
