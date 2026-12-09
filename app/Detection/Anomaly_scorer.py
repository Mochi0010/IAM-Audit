import numpy as np
from sklearn.ensemble import IsolationForest


def automated_action_weight(action):
    if action.strip() == '*':
        return 50.0
    
    parts = action.split(':')
    if len(parts) < 2:
        return 1.0
    
    action_type = parts[1].lower()
    
    if action_type.startswith(('delete', 'remove', 'put', 'create', 'update', 'assume', 'attach', 'detach', 'pass')):
        return 5.0
    elif action_type.startswith(('get', 'list', 'describe', 'select', 'read')):
        return 1.0
    else:
        return 2.5


def _compute_heuristic_scores(G):
    scores = {}

    for node, data in G.nodes(data=True):
        if data.get('category') not in ['User', 'Role']:
            continue
            
        total_privilege_weight = 0
        
        for policy in G.neighbors(node):
            policy_data = G.nodes[policy]
            if policy_data.get('type') != 'Policy':
                continue
            for action_node in G.neighbors(policy):
                action_data = G.nodes[action_node]
                if action_data.get('type') != 'Action':
                    continue
                total_privilege_weight += automated_action_weight(action_node)
        
        policy_names = [p.lower() for p in G.neighbors(node) if G.nodes[p].get('type') == 'Policy']
        if any('admin' in p or 'fullaccess' in p for p in policy_names):
            total_privilege_weight *= 5.0
            
        connectivity = G.degree(node)
        scores[node] = connectivity * total_privilege_weight

    return scores


def _compute_ml_scores(entity_nodes, node_vectors):
    if len(entity_nodes) < 5:
        return {n: 0.5 for n in entity_nodes}

    nodes_with_vectors = [n for n in entity_nodes if n in node_vectors]
    if len(nodes_with_vectors) < 5:
        return {n: 0.5 for n in entity_nodes}

    X = np.array([node_vectors[n] for n in nodes_with_vectors])

    model = IsolationForest(
        contamination=0.1,
        random_state=42,
        n_estimators=200,
    )
    model.fit(X)

    raw_scores = model.decision_function(X)

    min_s, max_s = raw_scores.min(), raw_scores.max()
    if max_s - min_s == 0:
        normalized = np.full_like(raw_scores, 0.5)
    else:
        normalized = 1.0 - (raw_scores - min_s) / (max_s - min_s)

    ml_scores = {nodes_with_vectors[i]: float(normalized[i]) for i in range(len(nodes_with_vectors))}

    for n in entity_nodes:
        if n not in ml_scores:
            ml_scores[n] = 0.5

    return ml_scores


def calculate_anomaly_scores(G, node_vectors, h_weight=0.4, ml_weight=0.6):
    heuristic_scores = _compute_heuristic_scores(G)
    entity_nodes = list(heuristic_scores.keys())

    if not entity_nodes:
        return {}

    h_values = np.array([heuristic_scores[n] for n in entity_nodes])
    h_min, h_max = h_values.min(), h_values.max()
    if h_max - h_min == 0:
        h_normalized = {n: 0.5 for n in entity_nodes}
    else:
        h_normalized = {
            entity_nodes[i]: float((h_values[i] - h_min) / (h_max - h_min))
            for i in range(len(entity_nodes))
        }

    ml_scores = _compute_ml_scores(entity_nodes, node_vectors)

    combined = {}
    for n in entity_nodes:
        combined[n] = h_weight * h_normalized[n] + ml_weight * ml_scores[n]

    c_values = np.array([combined[n] for n in entity_nodes])
    mean = np.mean(c_values)
    std = np.std(c_values)

    high_threshold = mean + 2 * std if std > 0 else mean + 0.1
    medium_threshold = mean + 1 * std if std > 0 else mean + 0.05

    risk_report = {}
    for n in entity_nodes:
        score = combined[n]
        if score >= high_threshold:
            level = "HIGH"
        elif score >= medium_threshold:
            level = "MEDIUM"
        else:
            level = "LOW"

        risk_report[n] = {
            "score": round(score * 100, 2),
            "level": level,
        }

    return risk_report