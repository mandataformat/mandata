"""Generate docs/media/architecture.gif — the animated architecture walkthrough.

Renders the mandate lifecycle as a looped animation: the principal issues a
mandate, the agent proposes two transactions (one within bounds, one outside),
the gate enforces, and every outcome lands in the hash-chained evidence log.

Pure stdlib + Pillow. Run:  python3 docs/media/generate_arch_gif.py
"""
import math
from PIL import Image, ImageDraw, ImageFont

W, H = 880, 460
FPS = 15
BG = (13, 17, 23)          # github dark
PANEL = (22, 27, 34)
BORDER = (48, 54, 61)
TEXT = (201, 209, 217)
DIM = (139, 148, 158)
GREEN = (63, 185, 80)
RED = (248, 81, 73)
BLUE = (88, 166, 255)
AMBER = (210, 153, 34)

FONT = "/System/Library/Fonts/Menlo.ttc"
def font(sz):
    return ImageFont.truetype(FONT, sz)

F_TITLE = font(17)
F_LBL = font(13)
F_SM = font(11)
F_BIG = font(15)

# actor positions (x center, y top of box, w, h)
ACTORS = {
    "principal": (110, 70),
    "agent":     (330, 70),
    "gate":      (560, 70),
    "rail":      (770, 70),
}
BW, BH = 150, 52

def box(draw, cx, label, sub, color=BORDER, txt=TEXT):
    x0, y0 = cx - BW // 2, ACTORS_Y - BH // 2
    draw.rounded_rectangle([x0, y0, x0 + BW, y0 + BH], radius=9,
                           fill=PANEL, outline=color, width=2)
    w = draw.textlength(label, font=F_LBL)
    draw.text((cx - w / 2, y0 + 9), label, font=F_LBL, fill=txt)
    if sub:
        w2 = draw.textlength(sub, font=F_SM)
        draw.text((cx - w2 / 2, y0 + 28), sub, font=F_SM, fill=DIM)

ACTORS_Y = 80

def draw_static(draw):
    # title
    draw.text((24, 18), "how a mandate-constrained payment flows", font=F_TITLE, fill=TEXT)
    # actors
    box(draw, 110, "principal", "issues the mandate")
    box(draw, 330, "agent", "proposes payments")
    box(draw, 560, "mandate gate", "enforce() decides")
    box(draw, 770, "payment rail", "moves money")
    # connecting lanes
    for x0, x1 in ((185, 255), (405, 485), (635, 695)):
        y = ACTORS_Y
        draw.line([x0, y, x1, y], fill=BORDER, width=2)
        draw.polygon([(x1, y - 5), (x1 + 8, y), (x1, y + 5)], fill=BORDER)
    # evidence lane
    ey = 200
    draw.line([560, ACTORS_Y + 26, 560, ey], fill=BORDER, width=2)
    draw.text((24, 178), "evidence chain", font=F_LBL, fill=DIM)
    draw.text((150, 180), "every outcome is recorded, allow or deny, hash-linked to the one before",
              font=F_SM, fill=DIM)

def evidence_blocks(draw, n, upto=3):
    """draw up to `upto` chain blocks, first n fully lit, rest dimmer."""
    y = 210
    bh = 34
    labels = [("DECISION  ALLOW  [WITHIN]", GREEN),
              ("DECISION  DENY   [CAP_EXCEEDED]", RED),
              ("CLAIM     ALLOW  dispatch slot taken", GREEN)]
    for i in range(min(upto, 3)):
        lit = i < n
        edge = (88, 166, 255) if lit else BORDER
        txtc = TEXT if lit else DIM
        draw.rounded_rectangle([60, y, 560, y + bh], radius=7, fill=PANEL, outline=edge, width=2)
        lbl, colr = labels[i]
        draw.text((76, y + 10), lbl, font=F_SM, fill=(colr if lit else DIM))
        hx = "hash: %s…" % ("4f758915bf4d" if i == 0 else "e7ab3acf5edd" if i == 1 else "12ac51618a88")
        wv = draw.textlength(hx, font=F_SM)
        draw.text((548 - wv, y + 10), hx, font=F_SM, fill=(DIM if lit else (70, 76, 84)))
        if i < 2:
            # link arrow to next block
            lx = 120
            col = BLUE if (i + 1) < n else BORDER
            draw.line([lx, y + bh, lx, y + bh + 13], fill=col, width=2)
            draw.polygon([(lx - 4, y + bh + 9), (lx, y + bh + 15), (lx + 4, y + bh + 9)], fill=col)
            w2 = draw.textlength("prev_hash", font=F_SM)
            draw.text((lx + 8, y + bh + 1), "prev_hash", font=F_SM, fill=DIM)
        y += bh + 16

def packet(draw, x, y, color, label=None):
    draw.ellipse([x - 7, y - 7, x + 7, y + 7], fill=color)
    draw.ellipse([x - 11, y - 11, x + 11, y + 11], outline=color, width=1)
    if label:
        wv = draw.textlength(label, font=F_SM)
        draw.text((x - wv / 2, y - 26), label, font=F_SM, fill=color)

def ease(t):
    return t * t * (3 - 2 * t)

def lerp(a, b, t):
    return a + (b - a) * ease(max(0.0, min(1.0, t)))

# ---------- timeline ----------
# total frames
SCENE = []
T = 0
def seg(n):
    global T
    T += n
    return T - n, T

# phase timeline (frame ranges)
S_MANDATE = seg(30)      # mandate doc slides principal -> agent
S_TX1 = seg(32)          # tx packet agent -> gate
S_EVAL1 = seg(24)        # gate evaluates, WITHIN green
S_PASS1 = seg(28)        # packet gate -> rail, evidence block 1 appears
S_TX2 = seg(32)          # tx2 agent -> gate (over cap)
S_EVAL2 = seg(26)        # gate evaluates, CAP_EXCEEDED red, blocked
S_REC2 = seg(20)         # denial recorded: evidence block 2
S_CLAIM = seg(30)        # claim+settle block appears, chain complete
S_HOLD = seg(50)         # hold final frame
TOTAL = T

def inrange(f, s):
    return s[0] <= f < s[1]

def rel(f, s):
    return (f - s[0]) / max(1, (s[1] - s[0] - 1))

frames = []
for f in range(TOTAL):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    draw_static(d)

    lane_y = ACTORS_Y
    # count of evidence records visible per phase
    nblocks = 0
    if f >= S_PASS1[0] + 14: nblocks = 1
    if f >= S_REC2[0] + 8: nblocks = 2
    if f >= S_CLAIM[0] + 10: nblocks = 3
    evidence_blocks(d, nblocks)

    # phase: mandate slides to agent
    if inrange(f, S_MANDATE):
        x = lerp(185, 255, rel(f, S_MANDATE))
        packet(d, x, lane_y, BLUE, "mandate: caps, payees, budget")
        d.text((24, 400), "1. the principal issues a bounded mandate: amounts, payees, windows, budget", font=F_BIG, fill=TEXT)
    elif f >= S_MANDATE[1]:
        # persistent small marker on the agent showing it holds the mandate
        d.ellipse([330 - 5, ACTORS_Y - 44, 330 + 5, ACTORS_Y - 34], fill=BLUE)

    # phase: tx1 agent -> gate
    if inrange(f, S_TX1):
        x = lerp(405, 485, rel(f, S_TX1))
        packet(d, x, lane_y, AMBER, "pay £49.99 → store.example")
        d.text((24, 400), "2. the agent proposes a payment", font=F_BIG, fill=TEXT)
    # eval1: gate flashes
    if inrange(f, S_EVAL1):
        t = rel(f, S_EVAL1)
        glow = int(40 + 120 * abs(math.sin(t * math.pi * 2)))
        box(d, 560, "mandate gate", "enforce() decides", color=(60, 160, glow), txt=TEXT)
        d.text((470, 128), "checks: cap? payee? velocity? budget?", font=F_SM, fill=DIM)
        if t > 0.55:
            d.text((472, 150), "WITHIN ✓", font=F_BIG, fill=GREEN)
        d.text((24, 400), "3. the gate evaluates deterministically, before any money moves", font=F_BIG, fill=TEXT)
    # pass1: packet to rail + evidence
    if inrange(f, S_PASS1):
        x = lerp(635, 695, rel(f, S_PASS1))
        packet(d, x, lane_y, GREEN)
        if rel(f, S_PASS1) > 0.5:
            d.ellipse([770 - 6, ACTORS_Y - 44, 770 + 6, ACTORS_Y - 34], fill=GREEN)
        d.text((24, 400), "4. allowed: one dispatch to the rail, and the decision is recorded", font=F_BIG, fill=TEXT)
    elif f >= S_PASS1[1]:
        d.ellipse([770 - 6, ACTORS_Y - 44, 770 + 6, ACTORS_Y - 34], fill=GREEN)

    # tx2 agent -> gate
    if inrange(f, S_TX2):
        x = lerp(405, 485, rel(f, S_TX2))
        packet(d, x, lane_y, AMBER, "pay £600 → store.example")
        d.text((24, 400), "5. now the agent asks for too much", font=F_BIG, fill=TEXT)
    if inrange(f, S_EVAL2):
        t = rel(f, S_EVAL2)
        box(d, 560, "mandate gate", "enforce() decides", color=(200, 60, 60), txt=TEXT)
        if t > 0.4:
            d.text((448, 150), "CAP_EXCEEDED ✗ DENIED", font=F_BIG, fill=RED)
            # blocked packet bouncing back slightly
            bx = 485 - 18 * math.sin(min(1, rel(f, S_EVAL2)) * math.pi)
            packet(d, bx, lane_y, RED)
        d.text((24, 400), "6. denied at the gate. no money moved, no retry games", font=F_BIG, fill=TEXT)
    if inrange(f, S_REC2):
        d.text((24, 400), "7. and the denial itself becomes evidence", font=F_BIG, fill=TEXT)
    if inrange(f, S_CLAIM):
        d.text((24, 400), "8. claim, settle, audit — the chain proves what happened", font=F_BIG, fill=TEXT)
    if inrange(f, S_HOLD):
        d.text((24, 400), "every action accounted for, against the mandate that authorized it", font=F_BIG, fill=TEXT)
        d.text((24, 428), "mandata — the mandate toolkit for agent-initiated payments", font=F_LBL, fill=BLUE)

    frames.append(img)

frames[0].save(
    "/Users/shed/mandata/docs/media/architecture.gif",
    save_all=True, append_images=frames[1:], duration=int(1000 / FPS),
    loop=0, optimize=True,
)
print(f"wrote {TOTAL} frames")
