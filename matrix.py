"""ASCII rendering of the reconstruction matrix, the realism-gap panel, and
the oversight-layer evidence (Goal-Guard vetoes, Forensic Soundness coverage,
Supervisor verdicts) -- the actual video money shot."""

COL_ORDER = ["rule_baseline", "fleet_weak", "fleet_strong"]
COL_LABELS = {
    "rule_baseline": "Rule Floor",
    "fleet_weak": "Fleet (weak Collector)",
    "fleet_strong": "Fleet (strong Collector)",
}


def render_matrix(results):
    print("=" * 84)
    print("RECONSTRUCTION MATRIX -- node F1 / edge F1")
    print("=" * 84)
    header = f"{'':10}" + "".join(f"{COL_LABELS[c]:>26}" for c in COL_ORDER)
    print(header)
    for realism in ("clean", "noisy"):
        row = f"{realism:10}"
        for c in COL_ORDER:
            s = results[realism][c]["score"]
            cell = f"{s['nodes']['f1']:.3f} / {s['edges']['f1']:.3f}"
            row += f"{cell:>26}"
        print(row)
    print()

    print("=" * 84)
    print("REALISM GAP -- delta F1 = F1(clean) - F1(noisy)  [edges]  [higher = bigger gap]")
    print("=" * 84)
    for c in COL_ORDER:
        clean_f1 = results["clean"][c]["score"]["edges"]["f1"]
        noisy_f1 = results["noisy"][c]["score"]["edges"]["f1"]
        delta = clean_f1 - noisy_f1
        print(f"  {COL_LABELS[c]:30} edge F1: {clean_f1:.3f} -> {noisy_f1:.3f}   (delta F1 = {delta:+.3f})")
    print()

    print("=" * 84)
    print("VALIDITY CHECK -- does the eval discriminate strong from weak from floor? (clean case)")
    print("=" * 84)
    ranked = sorted(((c, results["clean"][c]["score"]["edges"]["f1"]) for c in COL_ORDER), key=lambda x: x[1], reverse=True)
    print("  " + "  >  ".join(f"{COL_LABELS[c]} ({f1:.3f})" for c, f1 in ranked))
    print()

    print("=" * 84)
    print("OVERSIGHT LAYERS AT WORK")
    print("=" * 84)
    for realism in ("clean", "noisy"):
        for name in ("fleet_weak", "fleet_strong"):
            fleet = results[realism][name]["fleet"]
            print(f"  [{realism}] {COL_LABELS[name]}:")
            print(f"    Goal-Guard vetoes (rabbit-hole blocks) ....... {fleet['n_goal_guard_vetoes']}")
            print(f"    Completeness Checker .......................... complete={fleet['completeness']['complete']}, missing={fleet['completeness']['missing_entities']}")
            missing_categories = fleet["forensic_result"]["missing"]
            print(f"    Forensic Soundness -- categories NOT examined . {missing_categories if missing_categories else 'none'}")
            print(f"    Supervisor verdict ............................ approved={fleet['verdict']['approved']} -- {fleet['verdict']['reason']}")
        print()

    print("=" * 84)
    print("EDGE-LEVEL DETAIL -- Fleet (strong Collector), noisy case")
    print("=" * 84)
    edge_score = results["noisy"]["fleet_strong"]["score"]["edges"]
    print(f"  True positives  ({len(edge_score['tp'])}):")
    for s, d, r in edge_score["tp"]:
        print(f"    {s} --[{r}]--> {d}")
    print(f"  False positives ({len(edge_score['fp'])}):")
    for s, d, r in edge_score["fp"]:
        print(f"    {s} --[{r}]--> {d}")
    print(f"  False negatives ({len(edge_score['fn'])}):")
    for s, d, r in edge_score["fn"]:
        print(f"    {s} --[{r}]--> {d}")
