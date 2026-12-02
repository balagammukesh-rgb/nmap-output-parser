from pathlib import Path
import pandas as pd
import plotly.express as px
import streamlit as st
from nmap_parser import COLUMNS, parse_bytes, compare_records
from reporting import csv_bytes, json_bytes, pdf_bytes

st.set_page_config(page_title='Nmap Analytics | V2', page_icon='🛡️', layout='wide')
BASE=Path(__file__).resolve().parent
st.markdown('''<style>
.block-container {max-width: 1420px; padding-top: 2rem;}
[data-testid="stMetric"] {background: #152238; border: 1px solid #263952; padding: 1rem; border-radius: 12px;}
[data-testid="stMetricLabel"] {color: #a9bcd2;}
</style>''',unsafe_allow_html=True)
st.title('🛡️ Nmap Analytics Dashboard')
st.caption('V2.0 • Saved scan analysis • Host-aware reporting • No live scanning')
with st.sidebar:
    st.header('Workspace')
    mode=st.radio('Data source',['Upload saved reports','Demo mode'])
    if mode=='Upload saved reports':
        first=st.file_uploader('Primary scan',type=['txt','nmap','log','xml'])
        second=st.file_uploader('Comparison scan (optional)',type=['txt','nmap','log','xml'],key='second')
        confirmed=st.checkbox('I have permission to analyze these reports.')
    else:
        st.info('Fictional example reports using documentation-only IP addresses.')
    st.divider()
    st.caption('Uploads are processed in app memory. Do not upload confidential information to a public deployment. No external lookups or network scans are performed.')

if mode=='Demo mode':
    source='demo.txt'; first_data=(BASE/source).read_bytes(); second_data=(BASE/'demo_second.txt').read_bytes(); second_name='demo_second.txt'
else:
    if not first or not confirmed:
        st.info('Upload an authorized saved scan or choose Demo mode in the sidebar.')
        st.stop()
    source=first.name; first_data=first.getvalue(); second_data=second.getvalue() if second else None; second_name=second.name if second else ''
try:
    rows=parse_bytes(first_data,source)
except Exception:
    st.error('Unable to parse the primary report. Check that it is a valid saved Nmap text or XML report with individual port rows and is within the upload limit.')
    st.stop()
df=pd.DataFrame(rows,columns=COLUMNS)
st.subheader('Overview')
st.caption(f'Primary report: {source} • Counts refer only to explicitly listed port rows.')
cols=st.columns(5)
for col, label, val in zip(cols,['Hosts','Port rows','Open','Filtered','Review matches'],[df.host.nunique(),len(df),int(df.state.eq('open').sum()),int(df.state.eq('filtered').sum()),int(df.risk.ne('').sum())]):
    col.metric(label,val)

tab1,tab2,tab3,tab4,tab5=st.tabs(['Overview','Port explorer','Review notes','Compare reports','Export'])
with tab1:
    c1,c2=st.columns(2)
    states=df.state.value_counts().rename_axis('State').reset_index(name='Count')
    services=df.service.value_counts().head(12).rename_axis('Service').reset_index(name='Count')
    with c1:
        fig=px.pie(states,names='State',values='Count',hole=.62,title='Port state distribution',color_discrete_sequence=['#2dd4bf','#64748b','#fbbf24','#60a5fa','#c084fc'])
        fig.update_layout(margin=dict(l=15,r=15,t=55,b=15)); st.plotly_chart(fig,use_container_width=True)
    with c2:
        fig=px.bar(services,x='Count',y='Service',orientation='h',title='Reported services (top 12)',color_discrete_sequence=['#2dd4bf'])
        fig.update_layout(yaxis={'categoryorder':'total ascending'},margin=dict(l=15,r=15,t=55,b=15)); st.plotly_chart(fig,use_container_width=True)
    st.markdown('**Host summary**')
    summary=df.assign(open_rows=df.state.eq('open').astype(int),review_rows=df.risk.ne('').astype(int)).groupby('host',as_index=False).agg(port_rows=('port','size'),open_rows=('open_rows','sum'),review_rows=('review_rows','sum'))
    st.dataframe(summary,hide_index=True,use_container_width=True)
with tab2:
    st.subheader('Search and filter')
    a,b,c=st.columns(3)
    with a: hosts=st.multiselect('Hosts',sorted(df.host.unique()))
    with b: states=st.multiselect('States',sorted(df.state.unique()))
    with c: protocols=st.multiselect('Protocols',sorted(df.protocol.unique()))
    query=st.text_input('Search host, port, service or version')
    filtered=df.copy()
    if hosts: filtered=filtered[filtered.host.isin(hosts)]
    if states: filtered=filtered[filtered.state.isin(states)]
    if protocols: filtered=filtered[filtered.protocol.isin(protocols)]
    if query:
        combined=filtered[['host','port','service','version']].astype(str).agg(' '.join,axis=1)
        filtered=filtered[combined.str.contains(query,case=False,regex=False,na=False)]
    st.caption(f'{len(filtered)} of {len(df)} rows')
    st.dataframe(filtered,hide_index=True,use_container_width=True)
    st.download_button('Download filtered CSV',csv_bytes(filtered.to_dict('records')),'filtered_report.csv','text/csv')
with tab3:
    st.subheader('Existing watch-list checks')
    st.info('These are rule-based review hints, not verified vulnerabilities, severity ratings or a complete security assessment.')
    review=df[df.risk.ne('')]
    if review.empty: st.info('No configured watch-list matches. This does not establish that the system is secure.')
    else: st.dataframe(review,hide_index=True,use_container_width=True)
    with st.expander('How review notes are generated'):
        st.write('The project checks open rows against its original port and version watch lists. A match suggests that an authorized administrator should review the configuration and vendor guidance. No active verification is performed.')
with tab4:
    st.subheader('Compare two saved reports')
    if second_data is None: st.info('Upload a second report in the sidebar to compare.')
    else:
        try:
            after=parse_bytes(second_data,second_name)
            changes=compare_records(rows,after)
            st.caption('Matches use host, protocol and port. Added or removed means present or absent in the report, not necessarily a real network change. Compare reports with the same scope.')
            if changes:
                delta=pd.DataFrame(changes)
                cc=st.columns(3)
                for col, label in zip(cc,['Added to report','Removed from report','Changed']): col.metric(label,int(delta.change.eq(label).sum()))
                st.dataframe(delta,hide_index=True,use_container_width=True)
                st.download_button('Download comparison CSV',csv_bytes(changes,['host','protocol','port','change','before','after']),'comparison.csv','text/csv')
            else: st.success('No differences in the listed host/port rows.')
        except Exception: st.error('Could not parse the comparison report. Check its format and size.')
with tab5:
    st.subheader('Export complete primary report')
    stem=Path(source).stem[:80] or 'scan'
    x,y=st.columns(2)
    with x: st.download_button('Download CSV',csv_bytes(rows),f'{stem}_report.csv','text/csv',use_container_width=True)
    with y: st.download_button('Download JSON',json_bytes(rows),f'{stem}_report.json','application/json',use_container_width=True)
    st.markdown('**PDF report**')
    if len(rows)>2000: st.info('PDF export is limited to 2,000 rows for cloud performance. CSV and JSON include all rows.')
    else:
        pdf_key='pdf_'+str(hash(first_data))
        if st.button('Prepare PDF report'):
            try:
                st.session_state['prepared_pdf']=(pdf_key,pdf_bytes(rows,source))
            except Exception: st.error('PDF creation failed. CSV and JSON are still available.')
        prepared=st.session_state.get('prepared_pdf')
        if prepared and prepared[0]==pdf_key: st.download_button('Download PDF',prepared[1],f'{stem}_report.pdf','application/pdf',use_container_width=True)
        st.caption('PDF text fields are shortened if unusually long. CSV and JSON preserve complete values.')
st.divider()
st.caption('Nmap Parser & Report Generator | Academic project | Offline report analysis')
