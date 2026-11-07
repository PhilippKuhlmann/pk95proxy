#!/usr/bin/env python3
"""Erzeugt web/world.json aus world-atlas (Natural Earth, gemeinfrei).

Aufruf: python3 -I tools/gen_world.py countries-50m.json codes.json web/world.json
Quellen: world-atlas@2.0.2/countries-50m.json, i18n-iso-countries@7.11.0/codes.json
Die Arcs werden einzeln vereinfacht, damit gemeinsame Grenzen deckungsgleich bleiben.
"""
import json
import math
import sys

TOLERANCE = 0.06   # Grad
MIN_AREA = 0.25    # Kleine Inseln in px² entfallen, außer sie sind das größte Teilstück.
WIDTH = 960
SCALE = WIDTH / (2 * math.pi * 0.8707)
NO_ID = {"Kosovo": "XK"}


def project(lon, lat):
    """Natural-Earth-Projektion."""
    l, p = math.radians(lon), math.radians(lat)
    p2 = p * p
    p4 = p2 * p2
    x = l * (0.8707 - 0.131979 * p2 + p4 * (-0.013791 + p4 * (0.003971 * p2 - 0.001529 * p4)))
    y = p * (1.007226 + p2 * (0.015085 + p4 * (-0.044475 + 0.028874 * p2 - 0.005916 * p4)))
    return x * SCALE, -y * SCALE


def simplify(pts, tol):
    if len(pts) < 3:
        return pts
    keep = [False] * len(pts)
    keep[0] = keep[-1] = True
    stack = [(0, len(pts) - 1)]
    while stack:
        a, b = stack.pop()
        ax, ay = pts[a]
        bx, by = pts[b]
        dx, dy = bx - ax, by - ay
        norm = math.hypot(dx, dy)
        best, idx = 0, None
        for i in range(a + 1, b):
            px, py = pts[i]
            d = math.hypot(px - ax, py - ay) if norm == 0 else abs(dy * (px - ax) - dx * (py - ay)) / norm
            if d > best:
                best, idx = d, i
        if idx is not None and best > tol:
            keep[idx] = True
            stack += [(a, idx), (idx, b)]
    return [p for p, k in zip(pts, keep) if k]


def clip(points, limit, keep_below):
    """Sutherland-Hodgman an einem Längengrad."""
    out = []
    inside = (lambda p: p[0] <= limit) if keep_below else (lambda p: p[0] >= limit)
    for i, cur in enumerate(points):
        prev = points[i - 1]
        if inside(cur) != inside(prev):
            t = (limit - prev[0]) / (cur[0] - prev[0])
            out.append((limit, prev[1] + t * (cur[1] - prev[1])))
        if inside(cur):
            out.append(cur)
    return out


def split_antimeridian(points):
    """Die Quelldaten laufen über ±180° durch. Flach gezeichnet würde daraus ein Balken quer
    über die Karte, darum wird der Ring abgewickelt und an der Datumsgrenze zerschnitten."""
    unwrapped = [points[0]]
    for lon, lat in points[1:]:
        last = unwrapped[-1][0]
        while lon - last > 180:
            lon -= 360
        while lon - last < -180:
            lon += 360
        unwrapped.append((lon, lat))
    lo, hi = min(p[0] for p in unwrapped), max(p[0] for p in unwrapped)
    if lo >= -180 and hi <= 180:
        return [unwrapped]
    pieces = []
    for shift in (-360, 0, 360):
        moved = [(lon + shift, lat) for lon, lat in unwrapped]
        part = clip(clip(moved, 180, True), -180, False) if moved else []
        if len(part) >= 3:
            pieces.append(part)
    return pieces


def main(topo_path, codes_path, out_path):
    topo = json.load(open(topo_path))
    numeric = {str(row[2]).zfill(3): row[0] for row in json.load(open(codes_path))}
    sx, sy = topo["transform"]["scale"]
    tx, ty = topo["transform"]["translate"]
    arcs = []
    for arc in topo["arcs"]:
        x = y = 0
        pts = []
        for dx, dy in arc:
            x += dx
            y += dy
            pts.append((x * sx + tx, y * sy + ty))
        arcs.append(simplify(pts, TOLERANCE))

    def rings_of(indices):
        out = []
        for i in indices:
            pts = arcs[i] if i >= 0 else arcs[~i][::-1]
            out.extend(pts if not out else pts[1:])
        return [[project(*p) for p in piece] for piece in split_antimeridian(out)]

    def area(r):
        return abs(sum(r[i][0] * r[(i + 1) % len(r)][1] - r[(i + 1) % len(r)][0] * r[i][1] for i in range(len(r)))) / 2

    features = []
    for g in topo["objects"]["countries"]["geometries"]:
        name = g.get("properties", {}).get("name", "")
        if name == "Antarctica" or "arcs" not in g:
            continue
        code = numeric.get(str(g.get("id", "")).zfill(3)) if g.get("id") else NO_ID.get(name)
        polys = [g["arcs"]] if g["type"] == "Polygon" else g["arcs"]
        rings = []
        for poly in polys:
            outer = rings_of(poly[0])
            holes = [piece for r in poly[1:] for piece in rings_of(r)]
            for k, piece in enumerate(outer):
                rings.append([piece] + (holes if k == 0 else []))
        biggest = max(area(p[0]) for p in rings)
        kept = [p for p in rings if area(p[0]) >= MIN_AREA or area(p[0]) == biggest]
        features.append((code, kept))

    all_pts = [pt for _, polys in features for poly in polys for r in poly for pt in r]
    x0, y0 = min(p[0] for p in all_pts), min(p[1] for p in all_pts)
    x1, y1 = max(p[0] for p in all_pts), max(p[1] for p in all_pts)

    def path(polys):
        parts = []
        for poly in polys:
            for r in poly:
                c = [(round(x - x0, 1), round(y - y0, 1)) for x, y in r]
                dedup = [c[0]] + [b for a, b in zip(c, c[1:]) if a != b]
                if len(dedup) >= 3:
                    parts.append("M" + "L".join(f"{x:g} {y:g}" for x, y in dedup) + "Z")
        return "".join(parts)

    countries, unnamed = {}, []
    for code, polys in features:
        d = path(polys)
        if not d:
            continue
        if code:
            countries[code] = countries.get(code, "") + d
        else:
            unnamed.append(d)

    # Ausschnitt Europa, im Seitenverhältnis der Weltkarte.
    w, h = x1 - x0, y1 - y0
    ax, ay = project(-13, 72)
    bx, _ = project(42, 50)
    _, by = project(15, 33)
    ew, eh = bx - ax, by - ay
    if ew / eh < w / h:
        ew = eh * w / h
    else:
        eh = ew * h / w
    out = {
        "world": [0, 0, round(w, 1), round(h, 1)],
        "europe": [round(ax - x0, 1), round(ay - y0, 1), round(ew, 1), round(eh, 1)],
        "countries": countries,
        "unnamed": unnamed,
    }
    with open(out_path, "w") as f:
        json.dump(out, f, separators=(",", ":"))
    longest = max((abs(a[0] - b[0]) for r in (p for _, ps in features for poly in ps for p in poly) for a, b in zip(r, r[1:])), default=0)
    print("laengste Kante", round(longest, 1), "px")
    print("Laender", len(countries), "ohne Code", len(unnamed), "viewBox", out["world"], "Europa", out["europe"])


if __name__ == "__main__":
    main(*sys.argv[1:4])
