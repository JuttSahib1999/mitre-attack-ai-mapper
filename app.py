import streamlit as st
import requests
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
import re

# Page Configuration
st.set_page_config(page_title="MITRE ATT&CK AI Mapper", page_icon="🛡️", layout="wide")

# Fetch and cache MITRE ATT&CK Data
@st.cache_data(ttl=86400)
def load_mitre_data():
    url = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
    try:
        response = requests.get(url)
        response.raise_for_status()
        data = response.json()
        
        techniques = []
        for obj in data.get('objects', []):
            if obj.get('type') == 'attack-pattern':
                mitre_id = next((ext['external_id'] for ext in obj.get('external_references', []) if ext['source_name'] == 'mitre-attack'), None)
                if mitre_id:
                    techniques.append({
                        'ID': mitre_id,
                        'Name': obj.get('name', 'Unknown'),
                        'Description': obj.get('description', 'No description available.'),
                        'URL': f"https://attack.mitre.org/techniques/{mitre_id.replace('.', '/')}"
                    })
        return pd.DataFrame(techniques)
    except Exception as e:
        st.error(f"Failed to fetch MITRE data. Please check your internet connection. Error: {e}")
        return pd.DataFrame()

def clean_text(text):
    """Normalize text by removing special characters and converting to lowercase."""
    text = re.sub(r'\W+', ' ', str(text).lower())
    return text

def analyze_event(event_text, df):
    """Analyze the security event using TF-IDF and Cosine Similarity."""
    df['clean_desc'] = df['Description'].apply(clean_text)
    clean_event = clean_text(event_text)
    
    vectorizer = TfidfVectorizer(stop_words='english')
    tfidf_matrix = vectorizer.fit_transform(df['clean_desc'].tolist() + [clean_event])
    
    # Calculate similarity between the event (last row) and all techniques
    cosine_similarities = cosine_similarity(tfidf_matrix[-1], tfidf_matrix[:-1]).flatten()
    df['Confidence Score (%)'] = (cosine_similarities * 100).round(2)
    
    # Filter and sort results
    results = df[df['Confidence Score (%)'] > 0].sort_values(by='Confidence Score (%)', ascending=False).head(10)
    return results[['ID', 'Name', 'Confidence Score (%)', 'URL', 'Description']]

# UI Layout
st.title("🛡️ AI MITRE ATT&CK Technique Mapper")
st.markdown("Analyze raw security events, alerts, or incident descriptions to automatically map them to MITRE ATT&CK techniques with confidence scores.")

df_mitre = load_mitre_data()

if df_mitre.empty:
    st.warning("Awaiting dataset. Please ensure you have internet access to download the MITRE ATT&CK framework.")
else:
    col1, col2 = st.columns([1, 1.5])
    
    with col1:
        st.subheader("Input Security Event")
        event_input = st.text_area(
            "Paste your security log or incident description here:", 
            height=300, 
            placeholder="e.g., An unknown executable was dropped into the AppData folder and subsequently established an outbound C2 connection over port 443..."
        )
        analyze_btn = st.button("Run AI Analysis", type="primary", use_container_width=True)
        
    with col2:
        st.subheader("ATT&CK Mapping Results")
        if analyze_btn:
            if not event_input.strip():
                st.error("Please enter a valid security event description.")
            else:
                with st.spinner("Analyzing event against MITRE framework..."):
                    results = analyze_event(event_input, df_mitre)
                    
                if results.empty:
                    st.info("No confident matches found. Try providing more context or keywords in the event description.")
                else:
                    st.dataframe(
                        results[['ID', 'Name', 'Confidence Score (%)', 'URL']],
                        column_config={
                            "URL": st.column_config.LinkColumn("MITRE Link"),
                            "Confidence Score (%)": st.column_config.ProgressColumn(
                                "Confidence (%)",
                                format="%f",
                                min_value=0,
                                max_value=100,
                            ),
                        },
                        hide_index=True,
                        use_container_width=True
                    )
                    
                    st.markdown("### Top Match Context")
                    top_match = results.iloc[0]
                    st.success(f"**{top_match['ID']} - {top_match['Name']}** (Score: {top_match['Confidence Score (%)']}%)")
                    with st.expander("Read MITRE Description"):
                        st.write(top_match['Description'])