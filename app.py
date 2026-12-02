from pathlib import Path
import hashlib
import pandas as pd
import plotly.express as px
import streamlit as st
from nmap_parser import COLUMNS, parse_bytes, compare_records
from reporting import csv_bytes, json_bytes, pdf_bytes

st.set_page_config(page_title='Nmap Analytics | V3', page_icon='🛡️', layout='wide')
BASE=Path(__file__).resolve().parent
st.markdown("""
<style>
.stApp {background: radial-gradient(ellipse at 88% 0%, #e8edff 0%, transparent 34%), #f6f8fc;}
.block-container {max-width: 1480px; padding-top: 2.4rem; padding-bottom: 3rem;}
[data-testid="stSidebar"] {background: #ffffff; border-right: 1px solid #e5eaf5;}
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] h2 {letter-spacing:-.04em;}
.brand-hero {position:relative; isolation:isolate; overflow:hidden; border:1px solid #dce3f8; background:linear-gradient(120deg,#fff 15%,#edf2ff 60%,#e4f7f7 100%); border-radius:24px; padding:clamp(24px,4vw,50px); margin-bottom:1.5rem; box-shadow:0 12px 40px rgba(50,73,140,.09); animation: rise .55s ease both;}
.brand-hero:after {content:""; position:absolute; width:310px;height:310px;right:-80px;top:-135px; border:42px solid rgba(102,118,229,.11); border-radius:50%; z-index:-1; animation: drift 8s ease-in-out infinite alternate;}
.brand-hero:before {content:""; position:absolute; width:150px;height:150px;right:90px;bottom:-105px; border-radius:50%;background:#c7efed;z-index:-1;}
.brand-eyebrow {font-size:.73rem;letter-spacing:.18em;font-weight:800;color:#4f46b5; text-transform:uppercase;}
.brand-heading {font-size:clamp(1.9rem,4vw,3.4rem);font-weight:800;line-height:1.1;letter-spacing:-.055em;color:#17243f;margin:.65rem 0 .7rem;}
.brand-description {max-width:630px;color:#52637d;font-size:1rem;line-height:1.65;}
.brand-chip {display:inline-flex;align-items:center;gap:7px;font-weight:700;font-size:.73rem;background:#fff;border:1px solid #e0e7f3;border-radius:999px;padding:7px 13px;color:#46567d;margin-top:12px;margin-right:6px;}
.brand-dot {width:8px;height:8px;border-radius:50%;background:#0d9488;}
[data-testid="stMetric"] {background:#fff;border:1px solid #e3e8f3; border-top:3px solid #6b72e7;border-radius:16px;padding:1rem;box-shadow:0 5px 18px rgba(39,58,110,.06);transition:transform .2s ease,box-shadow .2s ease;animation:rise .45s ease both;}
[data-testid="stMetric"]:hover {transform:translateY(-4px);box-shadow:0 14px 25px rgba(39,58,110,.11);}
[data-testid="stMetricLabel"] {color:#5d6a85;}
[data-testid="stMetricValue"] {color:#23345c;letter-spacing:-.05em;}
[data-testid="stPlotlyChart"] {background:#fff;border:1px solid #e3e8f3;border-radius:18px;padding:8px;overflow:hidden;}
[data-testid="stDataFrame"] {border:1px solid #e3e8f3;border-radius:12px;overflow:hidden;}
.stTabs [data-baseweb="tab-list"] {gap:7px;background:#fff;border-radius:14px;padding:5px;overflow-x:auto; border:1px solid #e3e8f3;}
.stTabs [data-baseweb="tab"] {padding:8px 14px;border-radius:10px;transition:background .18s ease;white-space:nowrap;}
.stTabs [aria-selected="true"][data-baseweb="tab"] {background:#eef0ff;color:#423bb9;}
.stButton button,.stDownloadButton button {border-radius:12px;font-weight:650;transition:transform .18s ease,box-shadow .18s ease;}
.stButton button:hover,.stDownloadButton button:hover {transform:translateY(-2px);box-shadow:0 5px 16px rgba(79,70,229,.14);}
[data-testid="stFileUploaderDropzone"] {background:#f6f8ff;border:1px dashed #b9c3ea;border-radius:14px;}
@keyframes rise {from{opacity:0;transform:translateY(9px)}to{opacity:1;transform:translateY(0)}}
@keyframes drift {from{transform:translate(0,0) rotate(0)}to{transform:translate(-24px,17px) rotate(25deg)}}
@media(prefers-reduced-motion:reduce){.brand-hero,.brand-hero:after,[data-testid="stMetric"]{animation:none!important;} .stButton button,.stDownloadButton button,[data-testid="stMetric"],.stTabs [data-baseweb="tab"]{transition:none!important;transform:none!important;}}
@media(max-width:640px){.block-container{padding-left:1rem;padding-right:1rem;} .brand-hero{padding:22px;}.brand-hero:after{opacity:.5;}}
</style>
<div class="brand-hero">
<div class="brand-eyebrow">NMAP STUDIO / VERSION 03</div>
<div class="brand-heading" role="heading" aria-level="1">Nmap Analytics Studio.</div>
<div class="brand-description">Understand saved reports with interactive visual summaries, clean tables and professional exports.</div>
<span class="brand-chip"><span class="brand-dot"></span> Offline report analysis</span><span class="brand-chip">V3.0 · Premium light</span>
</div>
""",unsafe_allow_html=True)
with st.sidebar:
    st.markdown('### ◈ Nmap Studio')
    st.caption('YOUR ANALYSIS WORKSPACE')
    st.divider()
    mode=st.radio('Data source',['Demo mode','Upload saved reports'])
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

tab1,tab2,tab3,tab4,tab5,tab6=st.tabs(['Overview','Port explorer','Review notes','Compare reports','Report quality','Export'])
with tab1:
    c1,c2=st.columns(2)
    states=df.state.value_counts().rename_axis('State').reset_index(name='Count')
    services=df.service.value_counts().head(12).rename_axis('Service').reset_index(name='Count')
    with c1:
        fig=px.pie(states,names='State',values='Count',hole=.62,title='Port state distribution',color_discrete_map={'open':'#159a91','closed':'#8493b5','filtered':'#e9ac49'},color_discrete_sequence=['#6866df','#50b3dd','#b38de0'])
        fig.update_traces(textposition='inside',textinfo='percent')
        fig.update_layout(template='plotly_white',paper_bgcolor='rgba(0,0,0,0)',font=dict(color='#334365'),margin=dict(l=15,r=15,t=55,b=15)); st.plotly_chart(fig,use_container_width=True,config={'displaylogo':False})
    with c2:
        fig=px.bar(services,x='Count',y='Service',orientation='h',title='Reported services (top 12)',color_discrete_sequence=['#6b72e7'])
        fig.update_layout(template='plotly_white',paper_bgcolor='rgba(0,0,0,0)',plot_bgcolor='rgba(0,0,0,0)',font=dict(color='#334365'),yaxis={'categoryorder':'total ascending'},margin=dict(l=15,r=15,t=55,b=15)); st.plotly_chart(fig,use_container_width=True,config={'displaylogo':False})
    st.markdown('**Report breakdown**')
    protocol_counts=df.groupby(['protocol','state'],as_index=False).size()
    protocol_chart=px.bar(protocol_counts,x='protocol',y='size',color='state',barmode='group',labels={'protocol':'Protocol','size':'Rows','state':'State'},color_discrete_map={'open':'#159a91','closed':'#8493b5','filtered':'#e9ac49'})
    protocol_chart.update_layout(template='plotly_white',paper_bgcolor='rgba(0,0,0,0)',plot_bgcolor='rgba(0,0,0,0)',height=280,margin=dict(l=20,r=20,t=20,b=20),legend_title_text='State')
    st.plotly_chart(protocol_chart,use_container_width=True,config={'displaylogo':False})
    st.markdown('**Host summary**')
    summary=df.assign(open_rows=df.state.eq('open').astype(int),review_rows=df.risk.ne('').astype(int)).groupby('host',as_index=False).agg(port_rows=('port','size'),open_rows=('open_rows','sum'),review_rows=('review_rows','sum'))
    st.dataframe(summary,hide_index=True,use_container_width=True)
    st.download_button('Download host summary',csv_bytes(summary.to_dict('records'),list(summary.columns)),'host_summary.csv','text/csv')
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
    st.subheader('Report quality & file details')
    st.caption('These checks describe completeness and consistency of the uploaded file, not network safety.')
    duplicates=int(df.duplicated(subset=['host','protocol','port']).sum())
    unknown_host=int(df.host.isin(['Unknown host','Unspecified host']).sum())
    unknown_service=int(df.service.isin(['unknown','']).sum())
    q1,q2,q3=st.columns(3)
    q1.metric('Repeated host / port keys',duplicates)
    q2.metric('Unspecified host rows',unknown_host)
    q3.metric('Unknown service rows',unknown_service)
    if duplicates:
        st.warning('Repeated keys were found. Check duplicate records before comparing reports.')
    else:
        st.success('No repeated host / protocol / port keys found.')
    st.dataframe(pd.DataFrame([{'Property':'File name','Value':source},{'Property':'File size','Value':f'{len(first_data)/1024:.1f} KB'},{'Property':'Listed rows','Value':str(len(df))},{'Property':'SHA-256 file fingerprint','Value':hashlib.sha256(first_data).hexdigest()}]),hide_index=True,use_container_width=True)
    st.info('A missing service or version is not automatically an error. Saved reports may omit these fields.')
    st.caption('Fingerprints identify file contents; they do not validate authenticity.')
with tab6:
    st.subheader('Export complete primary report')
    st.caption('Download structured data, a printable report or a compact text summary.')
    stem=Path(source).stem[:80] or 'scan'
    x,y=st.columns(2)
    with x: st.download_button('Download CSV',csv_bytes(rows),f'{stem}_report.csv','text/csv',use_container_width=True)
    with y: st.download_button('Download JSON',json_bytes(rows),f'{stem}_report.json','application/json',use_container_width=True)
    overview_text="Nmap Analytics Studio - Report Summary\n"
    overview_text+=f"Source: {source}\nListed hosts: {df.host.nunique()}\nListed rows: {len(df)}\n"
    overview_text+="State distribution:\n"+"\n".join(f"{state}: {count}" for state,count in df.state.value_counts().items())
    overview_text+="\n\nCounts describe only listed rows. This is not a security assessment.\n"
    st.download_button('Download summary TXT',overview_text,'report_summary.txt','text/plain',use_container_width=True)
    st.markdown('**PDF report**')
    if len(rows)>2000: st.info('PDF export is limited to 2,000 rows for cloud performance. CSV and JSON include all rows.')
    else:
        pdf_key=hashlib.sha256(first_data).hexdigest()+'|'+source
        if st.button('Prepare PDF report'):
            try:
                st.session_state['prepared_pdf']=(pdf_key,pdf_bytes(rows,source))
            except Exception: st.error('PDF creation failed. CSV and JSON are still available.')
        prepared=st.session_state.get('prepared_pdf')
        if prepared and prepared[0]==pdf_key: st.download_button('Download PDF',prepared[1],f'{stem}_report.pdf','application/pdf',use_container_width=True)
        st.caption('PDF text fields are shortened if unusually long. CSV and JSON preserve complete values.')
st.divider()
st.caption('Nmap Analytics Studio V3.0 | Academic project | Saved report analysis')
