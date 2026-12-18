"""
Live dashboard:  streamlit run 03_dashboard.py
Reads alerts.jsonl and stats.json written by 02_live_ids.py
"""
import json
import os

import pandas as pd
import streamlit as st

ALERTS, STATS, COMPARISON = "alerts.jsonl", "stats.json", "model_comparison.csv"

st.set_page_config(page_title="ML Network IDS", page_icon="🛡️", layout="wide")
st.title("🛡️ Real-Time ML Network IDS")


def load_alerts():
    if not os.path.exists(ALERTS):
        return pd.DataFrame()
    rows = []
    with open(ALERTS) as fh:
        for line in fh:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    df = pd.DataFrame(rows)
    if not df.empty:
        df["ts"] = pd.to_datetime(df["time"])
    return df


def load_stats():
    try:
        with open(STATS) as fh:
            return json.load(fh)
    except Exception:
        return {}


@st.fragment(run_every=2)
def live_view():
    df, stats = load_alerts(), load_stats()

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Flows analysed", stats.get("flows", 0))
    c2.metric("Attack flows", stats.get("attacks", 0))
    c3.metric("Alerts", len(df))
    c4.metric("Unique attackers", df["src_ip"].nunique() if not df.empty else 0)
    c5.metric("Model", stats.get("model", "-"))

    if df.empty:
        st.success("No attacks detected yet - network looks clean.")
        return

    left, right = st.columns(2)
    with left:
        st.subheader("Attacks by type (flows)")
        st.bar_chart(df.groupby("attack")["count"].sum())
    with right:
        st.subheader("Attack timeline")
        tl = (df.pivot_table(index=pd.Grouper(key="ts", freq="5s"), columns="attack",
                             values="count", aggfunc="sum").fillna(0))
        st.area_chart(tl)

    st.subheader("Suspicious sources")
    att = (df.groupby(["src_ip", "src_mac"])
             .agg(attacks=("attack", lambda s: ", ".join(sorted(set(s)))),
                  flows=("count", "sum"),
                  max_confidence=("confidence", "max"),
                  last_seen=("time", "max"),
                  blocked=("blocked", "max"))
             .reset_index().sort_values("flows", ascending=False))
    st.dataframe(att, use_container_width=True, hide_index=True)

    st.subheader("Latest alerts")
    st.dataframe(df.sort_values("ts", ascending=False)
                   .drop(columns=["ts"]).head(30),
                 use_container_width=True, hide_index=True)


live_view()

with st.sidebar:
    st.header("Model comparison")
    if os.path.exists(COMPARISON):
        st.dataframe(pd.read_csv(COMPARISON).round(4), hide_index=True)
    else:
        st.caption("Run the training notebook to generate model_comparison.csv")
    if st.button("Clear alerts"):
        for p in (ALERTS,):
            if os.path.exists(p):
                os.remove(p)
        st.rerun()
