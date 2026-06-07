import networkx as nx
import pandas as pd
import io
import sys
import os

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from Vector_gen import generate_feature_vectors
from Anomaly_scorer import calculate_anomaly_scores


def build_graph_from_csv(file_buffer):
    df = pd.read_csv(file_buffer)
    G = nx.DiGraph()

    for _, row in df.iterrows():
        entity = str(row['EntityName'])
        policy = str(row['PolicyName'])

        G.add_node(entity, type='Entity', category=str(row['EntityType']))
        G.add_node(policy, type='Policy')
        G.add_edge(entity, policy, rel='ATTACHED_TO')

        if pd.notna(row.get('Action')):
            action = str(row['Action'])
            G.add_node(action, type='Action')
            G.add_edge(policy, action, rel='ALLOWS')

    return G

def generate_description(node, G, level):
    if level == "LOW":
        return "No significant risk detected."
    
    parts = []
    
    policies = []
    actions = []
    for neighbor in G.neighbors(node):
        if G.nodes[neighbor].get('type') == 'Policy':
            policies.append(neighbor)
            for action_node in G.neighbors(neighbor):
                if G.nodes[action_node].get('type') == 'Action':
                    actions.append(action_node)
    
    if '*' in actions:
        parts.append('Wildcard (*) access granted')
    
    high_risk_verbs = ('delete', 'remove', 'put', 'create', 'update', 'attach', 'detach', 'pass', 'assume')
    high_risk_actions = [a for a in actions if any(a.split(':')[-1].lower().startswith(v) for v in high_risk_verbs)]
    if high_risk_actions:
        parts.append(f'{len(high_risk_actions)} write/admin permissions detected')
    
    iam_actions = [a for a in actions if a.lower().startswith('iam:')]
    if iam_actions:
        parts.append('IAM modification access — privilege escalation risk')
    
    admin_keywords = ('admin', 'fullaccess', 'poweruser')
    admin_policies = [p for p in policies if any(k in p.lower() for k in admin_keywords)]
    if admin_policies:
        names = ', '.join(admin_policies[:2])
        parts.append(f'Elevated policy: {names}')
    
    if len(policies) >= 5:
        parts.append(f'Excessive policy attachment ({len(policies)} policies)')
    
    if not parts:
        parts.append(f'{len(actions)} permissions across {len(policies)} policies — statistically anomalous')
    
    return ' | '.join(parts)

def run_audit_from_buffer(file_buffer):
    raw = file_buffer.read()
    text = raw.decode('utf-8') if isinstance(raw, bytes) else raw
    
    if text.strip().startswith('<'):
        G = nx.read_graphml(io.StringIO(text))
    else:
        G = build_graph_from_csv(io.StringIO(text))
        
    vectors = generate_feature_vectors(G)
    
    risk_report = calculate_anomaly_scores(G, vectors)

    report = {"users": []}
    
    for entity, data in risk_report.items():
        if data['level'] == "LOW":
            continue
        
        report["users"].append({
            "name": entity,
            "score": float(round(data['score'], 2)),
            "level": data['level'],
            "description": generate_description(entity, G, data['level'])
        })

    report["users"] = sorted(report["users"], key=lambda x: x['score'], reverse=True)[:15]
        
    return report

def run_audit(graph_path):
    if not os.path.exists(graph_path):
        print(f"Error: File {graph_path} not found.")
        return
        
    with open(graph_path, 'rb') as f:
        data = run_audit_from_buffer(f)
        for cat, items in data.items():
            print(f"--- {cat.upper()} ---")
            for item in items:
                print(item)

if __name__ == "__main__":
    run_audit("IAM_Graph.graphml")