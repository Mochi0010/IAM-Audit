import networkx as nx
import numpy as np
from collections import Counter


def _compute_permission_entropy(G, node):
    actions = []
    for neighbor in G.neighbors(node):
        if G.nodes[neighbor].get('type') == 'Policy':
            for action_node in G.neighbors(neighbor):
                if G.nodes[action_node].get('type') == 'Action':
                    actions.append(action_node)

    if not actions:
        return 0.0

    service_counts = Counter()
    for action in actions:
        if action.strip() == '*':
            service_counts['WILDCARD'] += 1
        else:
            parts = action.split(':')
            service_counts[parts[0]] += 1

    total = sum(service_counts.values())
    if total <= 1:
        return 0.0

    probs = np.array([count / total for count in service_counts.values()])
    entropy = -np.sum(probs * np.log2(probs + 1e-12))
    return float(entropy)


def generate_feature_vectors(G):
    deg_map = nx.degree_centrality(G)
    close_map = nx.closeness_centrality(G)
    bet_map = nx.betweenness_centrality(G)
    pr_map = nx.pagerank(G, alpha=0.85)

    nodes = list(G.nodes())
    raw_degrees = np.array([deg_map[n] for n in nodes])

    mean = np.mean(raw_degrees)
    std_dev = np.std(raw_degrees)

    entity_nodes = [n for n in nodes if G.nodes[n].get('category') in ['User', 'Role']]
    entropy_map = {}
    for n in entity_nodes:
        entropy_map[n] = _compute_permission_entropy(G, n)

    all_entropies = list(entropy_map.values())
    ent_mean = np.mean(all_entropies) if all_entropies else 0.0
    ent_std = np.std(all_entropies) if all_entropies else 1.0

    node_vectors = {}
    for n in nodes:
        z_score = 0.0 if std_dev == 0 else (deg_map[n] - mean) / std_dev

        raw_entropy = entropy_map.get(n, 0.0)
        ent_z = 0.0 if ent_std == 0 else (raw_entropy - ent_mean) / ent_std

        node_vectors[n] = np.array([
            z_score,
            close_map[n],
            bet_map[n],
            pr_map[n],
            ent_z,
        ])

    return node_vectors


def visual_test_cue(node_vectors):
    print(f"{'Node Name':<25} | {'Z-Score':<10} | {'Closeness':<10} | {'Betweenness':<10} | {'PageRank':<10} | {'Entropy':<10}")
    print("-" * 90)

    sorted_nodes = sorted(node_vectors.items(), key=lambda item: item[1][0], reverse=True)

    for name, vec in sorted_nodes[:10]:
        print(f"{name[:25]:<25} | {vec[0]:.4f}   | {vec[1]:.4f}    | {vec[2]:.4f}    | {vec[3]:.6f} | {vec[4]:.4f}")

if __name__ == "__main__":
    try:
        G = nx.read_graphml("IAM_Graph.graphml")

        vectors = generate_feature_vectors(G)

        print("\n[VEC_GEN] Vector Generation Successful. Top 10 nodes by Power:")
        visual_test_cue(vectors)

    except Exception as e:
        print(f"Error loading graph: {e}")