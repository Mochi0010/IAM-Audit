import pandas as pd
import networkx as nx
import os

BASE_DIR = r"C:\Stuff\AntiGravity"
INPUT_CSV = os.path.join(BASE_DIR, "Final.csv")
OUTPUT_FILE = os.path.join(BASE_DIR, "IAM_Graph.graphml")

def run_project_step_1():
    print("--- IAM Graph Construction Started ---")
    
    if not os.path.exists(INPUT_CSV):
        print(f"ERROR: Cannot find {INPUT_CSV}")
        return

    try:
        df = pd.read_csv(INPUT_CSV)
        G = nx.DiGraph()

        for _, row in df.iterrows():
            entity = str(row['EntityName'])
            policy = str(row['PolicyName'])
            
            G.add_node(entity, type='Entity', category=row['EntityType'])
            G.add_node(policy, type='Policy')
            G.add_edge(entity, policy, rel='ATTACHED_TO')
            
            if pd.notna(row['Action']):
                action = str(row['Action'])
                G.add_node(action, type='Action')
                G.add_edge(policy, action, rel='ALLOWS')

        nx.write_graphml(G, OUTPUT_FILE)
        
        print("\n--- RESULTS ---")
        print(f"Nodes Created: {G.number_of_nodes()}")
        print(f"Edges Created: {G.number_of_edges()}")
        print(f"File Saved to: {OUTPUT_FILE}")
        
        if "Security_Anomaly" in G:
            print("Target 'Security_Anomaly' found and mapped.")

    except Exception as e:
        print(f"AN ERROR OCCURRED: {e}")

if __name__ == "__main__":
    run_project_step_1()
    print("\n" + "="*30)
    input("DONE! Press Enter to close this window...")