for this project you can use C:\Users\User\Desktop\projects\Computer-Networks-Course-Projects for reference.

# TCP/IP Routing Simulator — AI Agent Project Brief

## Project Overview

Build a **custom TCP/IP Routing Simulator** in C++ that simulates a real network of nodes, implements routing protocols from scratch, and is tested via Python scripts and Bash automation. This project is designed to demonstrate deep knowledge of networking fundamentals, systems programming, and test-driven development — directly aligned with the target job description.

---

## Goals & Motivation

This project exists to demonstrate:

- Hands-on understanding of **TCP/IP protocol stack** (layers 2–4)
- Implementation of **IP Routing algorithms** (Distance Vector and/or Link State/OSPF-style)
- Proficiency in **C++ systems programming** for performance-critical network simulation
- Ability to write **Python test scripts** and **Bash automation** around a C++ core
- Clean **Git workflow** with meaningful commits, branches, and PR-style discipline

---

## Tech Stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| Core Simulator | C++17 | Node simulation, routing tables, packet forwarding |
| Test Automation | Python 3.10+ | Test case runner, topology loader, result validation |
| Shell Automation | Bash | Build scripts, CI simulation, environment setup |
| Version Control | Git | Feature-branch workflow, clean commits |
| Build System | CMake | Cross-platform C++ build management |
| Optional Visualization | Python (NetworkX + Matplotlib) | Visualize topology and routing paths |

---

## Architecture

### High-Level System Design

```
┌────────────────────────────────────────────────────────┐
│                   Simulator Core (C++)                  │
│                                                        │
│  ┌──────────┐    ┌──────────┐    ┌──────────┐         │
│  │  Node A  │───▶│  Node B  │───▶│  Node C  │         │
│  │ 10.0.0.1 │    │ 10.0.0.2 │    │ 10.0.0.3 │         │
│  └──────────┘    └──────────┘    └──────────┘         │
│        │                                   │           │
│        └──────────────────────────────────▶│           │
│                                            │           │
│  [Routing Table Manager]  [Packet Forwarder]           │
│  [Link State DB / DV Table]  [Event Scheduler]         │
└────────────────────────────────────────────────────────┘
           │                        ▲
           ▼                        │
┌──────────────────┐    ┌──────────────────────────┐
│  Topology Config │    │   Python Test Runner     │
│  (JSON / .conf)  │    │   + Bash CI Scripts      │
└──────────────────┘    └──────────────────────────┘
```

### Component Breakdown

#### 1. `Node` Class (C++)
Represents a network router/node.

**Attributes:**
- `node_id` — Unique identifier
- `ip_address` — Configurable IPv4 address (e.g., `10.0.1.1`)
- `subnet_mask` — Subnet mask in CIDR notation
- `routing_table` — Map of destination → (next_hop, cost)
- `neighbors` — List of directly connected nodes with link costs
- `interface_list` — Simulated network interfaces

**Key Methods:**
```cpp
class Node {
public:
    Node(std::string id, std::string ip, int subnet_prefix);
    void add_neighbor(Node* neighbor, int link_cost);
    void receive_packet(Packet pkt);
    void forward_packet(Packet pkt);
    void update_routing_table(std::vector<RouteEntry> updates);
    void print_routing_table() const;
    RoutingTable get_table() const;
};
```

#### 2. `Packet` Struct (C++)
Simulates an IP packet traversing the network.

```cpp
struct Packet {
    std::string src_ip;
    std::string dst_ip;
    std::string payload;
    int ttl;              // Time-To-Live (decremented at each hop)
    int packet_id;
    std::vector<std::string> hop_trace;  // Path taken
};
```

#### 3. `NetworkTopology` Class (C++)
Manages the entire simulated network.

**Responsibilities:**
- Load topology from JSON config
- Initialize all nodes and links
- Trigger routing protocol convergence
- Handle node/link failure simulation
- Provide query API (e.g., `find_path(src, dst)`)

#### 4. `RoutingEngine` Class (C++)
Implements both routing algorithms as interchangeable strategies (Strategy Pattern).

```cpp
class RoutingEngine {
public:
    virtual void compute_routes(NetworkTopology& topo) = 0;
    virtual std::string name() const = 0;
    virtual ~RoutingEngine() = default;
};

class DistanceVectorEngine : public RoutingEngine { ... };
class LinkStateEngine : public RoutingEngine { ... };
```

---

## Routing Algorithms to Implement

### Algorithm 1: Distance Vector (Bellman-Ford)

**Concept:** Each node knows only about its direct neighbors and shares its full routing table with them. Routes converge iteratively.

**Implementation Steps:**
1. Each node initializes distance to itself = 0, all others = ∞
2. Each node broadcasts its distance vector to all neighbors
3. Upon receiving a neighbor's vector, apply Bellman-Ford update:
   ```
   dist[v] = min(dist[v], cost_to_neighbor + neighbor_dist[v])
   ```
4. Repeat until no changes occur (convergence)
5. Detect and handle **count-to-infinity** problem using split horizon

**Expected Output:**
```
[DV] Node A routing table after convergence:
  Dest: B  | Next Hop: B | Cost: 1
  Dest: C  | Next Hop: B | Cost: 3
  Dest: D  | Next Hop: B | Cost: 4
```

### Algorithm 2: Link State (Dijkstra's / OSPF-style)

**Concept:** Each node has full knowledge of the entire network topology and computes the shortest path tree using Dijkstra's algorithm.

**Implementation Steps:**
1. Each node floods its **Link State Advertisement (LSA)** to all nodes
2. Every node builds a complete graph of the network from received LSAs
3. Run **Dijkstra's shortest path** algorithm from self as source:
   ```
   Initialize dist[src] = 0, all others = ∞
   Use a min-priority-queue to process nodes greedily
   At each step: relax all edges from the current node
   ```
4. Build routing table from the shortest path tree
5. Simulate **LSA sequence numbers** to prevent stale updates

**Dijkstra's Core (C++ pseudocode):**
```cpp
void LinkStateEngine::compute_routes(NetworkTopology& topo) {
    for (auto& [node_id, node] : topo.nodes) {
        std::priority_queue<pair<int,string>, vector<pair<int,string>>, greater<>> pq;
        unordered_map<string, int> dist;
        unordered_map<string, string> prev;

        for (auto& [id, _] : topo.nodes) dist[id] = INT_MAX;
        dist[node_id] = 0;
        pq.push({0, node_id});

        while (!pq.empty()) {
            auto [d, u] = pq.top(); pq.pop();
            if (d > dist[u]) continue;
            for (auto& [v, cost] : topo.get_neighbors(u)) {
                if (dist[u] + cost < dist[v]) {
                    dist[v] = dist[u] + cost;
                    prev[v] = u;
                    pq.push({dist[v], v});
                }
            }
        }
        node.build_routing_table(dist, prev);
    }
}
```

---

## Topology Configuration (JSON)

Topologies are defined in JSON so they can be swapped without recompiling:

```json
{
  "nodes": [
    { "id": "A", "ip": "10.0.0.1", "prefix": 24 },
    { "id": "B", "ip": "10.0.0.2", "prefix": 24 },
    { "id": "C", "ip": "10.0.1.1", "prefix": 24 },
    { "id": "D", "ip": "10.0.1.2", "prefix": 24 }
  ],
  "links": [
    { "from": "A", "to": "B", "cost": 1 },
    { "from": "B", "to": "C", "cost": 2 },
    { "from": "C", "to": "D", "cost": 1 },
    { "from": "A", "to": "D", "cost": 10 }
  ]
}
```

Multiple topology files can be created for different test scenarios:
- `topology_simple.json` — linear chain (A→B→C→D)
- `topology_ring.json` — ring network with multiple paths
- `topology_complex.json` — mesh with asymmetric costs
- `topology_failure.json` — network with a broken link mid-simulation

---

## Python Test Runner

The Python layer wraps the compiled C++ simulator binary and validates output programmatically.

### `test_runner.py`

```python
#!/usr/bin/env python3
"""
TCP/IP Routing Simulator - Test Runner
Launches C++ simulator, validates routing table output, reports pass/fail.
"""

import subprocess
import json
import sys
import argparse
from pathlib import Path

SIMULATOR_BINARY = "./build/routing_sim"

class SimulatorTestCase:
    def __init__(self, name, topology, algorithm, expected_routes):
        self.name = name
        self.topology = topology
        self.algorithm = algorithm  # "dv" or "ls"
        self.expected_routes = expected_routes  # {node: {dest: (next_hop, cost)}}

    def run(self):
        result = subprocess.run(
            [SIMULATOR_BINARY, "--topology", self.topology, "--algo", self.algorithm, "--json-output"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode != 0:
            return False, f"Simulator crashed: {result.stderr}"

        actual = json.loads(result.stdout)
        return self.validate(actual)

    def validate(self, actual_output):
        for node, expected_table in self.expected_routes.items():
            actual_table = actual_output.get(node, {})
            for dest, (exp_hop, exp_cost) in expected_table.items():
                if dest not in actual_table:
                    return False, f"FAIL [{self.name}]: Node {node} missing route to {dest}"
                act_hop, act_cost = actual_table[dest]
                if act_cost != exp_cost:
                    return False, f"FAIL [{self.name}]: Node {node}→{dest}: expected cost {exp_cost}, got {act_cost}"
        return True, f"PASS [{self.name}]"


def load_test_suite(suite_file):
    with open(suite_file) as f:
        return json.load(f)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--suite", default="tests/test_suite.json", help="Test suite file")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    suite = load_test_suite(args.suite)
    passed, failed = 0, 0

    for test_def in suite["tests"]:
        tc = SimulatorTestCase(**test_def)
        ok, msg = tc.run()
        print(msg)
        if ok:
            passed += 1
        else:
            failed += 1

    print(f"\n{'='*40}")
    print(f"Results: {passed} passed, {failed} failed out of {passed+failed} tests")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
```

### `visualize_topology.py` (Bonus)

```python
import networkx as nx
import matplotlib.pyplot as plt
import json, sys

def visualize(topology_file, path=None):
    with open(topology_file) as f:
        topo = json.load(f)

    G = nx.Graph()
    for node in topo["nodes"]:
        G.add_node(node["id"], label=f"{node['id']}\n{node['ip']}")
    for link in topo["links"]:
        G.add_edge(link["from"], link["to"], weight=link["cost"])

    pos = nx.spring_layout(G, seed=42)
    labels = nx.get_edge_attributes(G, "weight")
    node_labels = {n: f"{n}\n{d['label'].split(chr(10))[1]}" for n, d in G.nodes(data=True)}

    nx.draw(G, pos, with_labels=True, labels={n: n for n in G.nodes()},
            node_color="lightblue", node_size=1200, font_size=10)
    nx.draw_networkx_edge_labels(G, pos, edge_labels=labels)

    if path:
        path_edges = list(zip(path, path[1:]))
        nx.draw_networkx_edges(G, pos, edgelist=path_edges, edge_color="red", width=3)

    plt.title(f"Network Topology: {topology_file}")
    plt.savefig("topology_visualization.png", dpi=150, bbox_inches="tight")
    plt.show()

if __name__ == "__main__":
    visualize(sys.argv[1], path=sys.argv[2].split(",") if len(sys.argv) > 2 else None)
```

---

## Bash Automation Scripts

### `build.sh` — Build the C++ project

```bash
#!/bin/bash
set -e

echo "==> Building TCP/IP Routing Simulator"
mkdir -p build
cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j$(nproc)
echo "==> Build complete: ./build/routing_sim"
```

### `run_tests.sh` — Full test automation pipeline

```bash
#!/bin/bash
set -e

echo "========================================"
echo "  TCP/IP Routing Simulator Test Suite"
echo "========================================"

# Step 1: Build
echo "[1/4] Building project..."
bash scripts/build.sh

# Step 2: Run C++ unit tests (Google Test)
echo "[2/4] Running C++ unit tests..."
./build/routing_sim_tests --gtest_output=xml:reports/cpp_tests.xml

# Step 3: Run Python integration tests
echo "[3/4] Running Python integration tests..."
python3 tests/test_runner.py --suite tests/test_suite.json --verbose

# Step 4: Generate topology visualization
echo "[4/4] Generating topology visualization..."
python3 scripts/visualize_topology.py topologies/topology_complex.json

echo ""
echo "========================================"
echo "  All tests complete!"
echo "========================================"
```

### `simulate_failure.sh` — Test link failure recovery

```bash
#!/bin/bash
echo "==> Running link failure simulation..."
./build/routing_sim \
    --topology topologies/topology_ring.json \
    --algo ls \
    --fail-link A:B \
    --fail-at-step 5 \
    --steps 20 \
    --verbose
echo "==> Done. Check output for re-convergence behavior."
```

---

## Project Structure

```
routing-simulator/
├── CMakeLists.txt
├── README.md
├── .gitignore
│
├── src/                          # C++ source
│   ├── main.cpp
│   ├── node.cpp / node.h
│   ├── packet.h
│   ├── network_topology.cpp / .h
│   ├── routing_engine.h          # Abstract base
│   ├── distance_vector.cpp / .h
│   └── link_state.cpp / .h
│
├── tests/                        # Test files
│   ├── test_suite.json           # Python test cases
│   ├── test_runner.py
│   ├── cpp_tests/
│   │   ├── test_node.cpp
│   │   ├── test_dv.cpp
│   │   └── test_ls.cpp
│   └── reports/                  # Auto-generated test reports
│
├── topologies/                   # JSON topology configs
│   ├── topology_simple.json
│   ├── topology_ring.json
│   ├── topology_complex.json
│   └── topology_failure.json
│
├── scripts/                      # Bash scripts
│   ├── build.sh
│   ├── run_tests.sh
│   └── simulate_failure.sh
│
└── python/                       # Python utilities
    ├── test_runner.py
    └── visualize_topology.py
```

---

## Git Workflow (Clean History)

Follow a feature-branch model to demonstrate professional Git discipline.

### Branch Strategy

```
main
├── feature/core-node-class
├── feature/distance-vector-routing
├── feature/link-state-routing
├── feature/packet-forwarding
├── feature/json-topology-loader
├── feature/python-test-runner
├── feature/bash-automation
├── feature/link-failure-simulation
└── feature/topology-visualizer
```

### Commit Message Convention (Conventional Commits)

```
feat(node): add configurable IP address and subnet mask
feat(routing): implement Bellman-Ford distance vector algorithm
feat(routing): add Dijkstra link-state engine with LSA flooding
fix(dv): resolve count-to-infinity with split horizon
test(python): add integration tests for ring topology convergence
chore(cmake): configure GoogleTest for unit testing
docs(readme): add architecture diagram and build instructions
refactor(topology): extract JSON parser into dedicated class
```

### Example `.gitignore`

```gitignore
build/
*.o
*.a
*.out
__pycache__/
*.pyc
.vscode/
.DS_Store
reports/*.xml
topology_visualization.png
```

---

## Feature Roadmap

### Phase 1 — Core Simulator (Week 1)
- [ ] Node class with IP addressing
- [ ] Packet struct with TTL and hop trace
- [ ] NetworkTopology with JSON config loading
- [ ] Distance Vector routing (Bellman-Ford)
- [ ] Basic packet forwarding with TTL decrement

### Phase 2 — Link State + Testing (Week 2)
- [ ] Link State routing (Dijkstra's algorithm)
- [ ] LSA flooding simulation
- [ ] C++ unit tests with GoogleTest
- [ ] Python test runner with JSON test suite
- [ ] Bash build and test automation scripts

### Phase 3 — Advanced Features (Week 3)
- [ ] Link/node failure simulation and re-convergence
- [ ] Topology visualizer (NetworkX + Matplotlib)
- [ ] CLI flags (`--algo`, `--topology`, `--verbose`, `--json-output`)
- [ ] Simulation step-by-step trace mode
- [ ] Performance benchmarks (convergence time vs. topology size)

### Phase 4 — Polish (Week 4)
- [ ] README with architecture diagram and GIFs
- [ ] Clean Git history with PR descriptions
- [ ] Optional: Wireshark-like packet log output
- [ ] Optional: CIDR-based subnet matching and longest prefix match

---

## Key Concepts to Demonstrate (Job Description Alignment)

| Job Requirement | Project Coverage |
|----------------|-----------------|
| C/C++ development | Entire simulator core in C++17 |
| Python scripting | Test runner, topology visualizer |
| Bash automation | Build, test, simulation scripts |
| TCP/IP protocols | Packet struct with TTL, IP addressing, forwarding |
| IP Routing | Full DV + LS algorithm implementation |
| Read existing code | Contribution via feature branches, not rewrites |
| Test automation | Python test suite + GoogleTest unit tests |
| Linux environment | CMake build, Bash scripts, Linux-native C++ |
| GIT/CVS | Feature-branch workflow, conventional commits |
| Algorithmic knowledge | Bellman-Ford + Dijkstra's implemented from scratch |

---

## Build & Run Instructions (for the AI Agent)

### Prerequisites

```bash
sudo apt-get install -y cmake g++ python3 python3-pip
pip3 install networkx matplotlib
```

### Build

```bash
git clone https://github.com/your-username/routing-simulator.git
cd routing-simulator
bash scripts/build.sh
```

### Run a Simulation

```bash
# Distance Vector on ring topology
./build/routing_sim --topology topologies/topology_ring.json --algo dv --verbose

# Link State on complex mesh
./build/routing_sim --topology topologies/topology_complex.json --algo ls --json-output

# Simulate link failure (A-B link fails at step 5)
bash scripts/simulate_failure.sh
```

### Run All Tests

```bash
bash scripts/run_tests.sh
```

### Visualize Topology

```bash
python3 python/visualize_topology.py topologies/topology_complex.json
```

---

## Notes for the AI Agent

1. **Language Standard:** Use C++17. Enable with `-std=c++17` in CMakeLists.
2. **No external networking libraries** — this is a pure simulation. Do not use raw sockets or `libpcap`. Everything is in-memory.
3. **JSON parsing:** Use the header-only [nlohmann/json](https://github.com/nlohmann/json) library (`json.hpp` dropped into `src/`).
4. **Testing framework:** Use [GoogleTest](https://github.com/google/googletest) fetched via CMake's `FetchContent`.
5. **Output format:** The simulator must support `--json-output` flag for the Python test runner to parse routing tables.
6. **Thread safety is NOT required** — simulation is single-threaded and event-driven.
7. **Priority:** Correctness of routing algorithm > performance. Benchmark only after correctness is verified.
8. **Commit after each phase** — do not batch all work into one commit. Use the conventional commit format above.
9. **Split horizon for DV:** Implement it. Without it, count-to-infinity makes the DV algorithm useless in failure scenarios.
10. **TTL handling:** Packets with TTL=0 must be dropped and logged. This prevents infinite loops in buggy routing tables.
