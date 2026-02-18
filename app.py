from flask import Flask, render_template, request

app = Flask(__name__)

# Tables from your notes
P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
PC8 = [6, 3, 7, 4, 8, 5, 10, 9]
IP = [2, 6, 3, 1, 4, 8, 5, 7]
IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]
EP = [4, 1, 2, 3, 2, 3, 4, 1]
S0 = [[1, 0, 3, 2], [3, 2, 1, 0], [0, 2, 1, 3], [3, 1, 3, 2]]
S1 = [[0, 1, 2, 3], [2, 0, 1, 3], [3, 0, 1, 0], [2, 1, 0, 3]]

def permute(bits, table):
    return "".join(bits[i - 1] for i in table)

def xor(b1, b2):
    return "".join('1' if b1[i] != b2[i] else '0' for i in range(len(b1)))

@app.route('/')
def index():
    return render_template('index.html', results=None)

@app.route('/encrypt', methods=['POST'])
def encrypt():
    pt = request.form.get('plaintext')
    key = request.form.get('key')
    steps = []

    # --- STEP I: Key Gen ---
    p10_res = permute(key, P10)
    lk, rk = p10_res[:5], p10_res[5:]
    steps.append({"title": "Initial P-10", "detail": f"P-10({key}) → {p10_res} | Split: L={lk}, R={rk}"})

    # --- Initial Permutation ---
    ip_pt = permute(pt, IP)
    l, r = ip_pt[:4], ip_pt[4:]
    steps.append({"title": "Initial Permutation", "detail": f"IP({pt}) → {ip_pt} | L0:{l}, R0:{r}"})

    # --- 16 Rounds ---
    for i in range(1, 17):
        # 1. Left Shift with Arrow
        s = 1 if i == 1 else 2
        old_lk, old_rk = lk, rk
        lk, rk = lk[s:] + lk[:s], rk[s:] + rk[:s]
        shift_detail = f"LS-{s}: {old_lk} ➔ {lk} | {old_rk} ➔ {rk}"
        
        # 2. Round Key (PC-8)
        rk_val = permute(lk + rk, PC8)
        
        # 3. Expansion & XOR
        exp_r = permute(r, EP)
        xored = xor(exp_r, rk_val)
        xor_detail = f"EP(R{i-1}):{exp_r} ⊕ K{i}:{rk_val} = {xored}"
        
        # 4. S-Boxes
        s0_in, s1_in = xored[:4], xored[4:]
        r0, c0 = int(s0_in[0]+s0_in[3], 2), int(s0_in[1]+s0_in[2], 2)
        r1, c1 = int(s1_in[0]+s1_in[3], 2), int(s1_in[1]+s1_in[2], 2)
        s0_out = format(S0[r0][c0], '02b')
        s1_out = format(S1[r1][c1], '02b')
        f_res = s0_out + s1_out
        sbox_detail = f"S0[{r0}][{c0}]={s0_out}, S1[{r1}][{c1}]={s1_out} → F:{f_res}"
        
        # 5. Feistel Calculation
        new_r = xor(l, f_res)
        feistel_detail = f"R{i} = L{i-1}({l}) ⊕ F({f_res}) = {new_r}"
        
        steps.append({
            "title": f"ROUND {i}",
            "detail": f"{shift_detail}<br>{xor_detail}<br>{sbox_detail}<br>{feistel_detail}<br>Result: L{i}:{r}, R{i}:{new_r}"
        })
        
        l, r = r, new_r

    # --- STEP III: Final Cipher ---
    combined = r + l
    cipher = permute(combined, IP_INV)
    steps.append({"title": "Final Step (IP-1)", "detail": f"IP-1({combined}) = {cipher}"})

    return render_template('index.html', results=steps, pt_val=pt, k_val=key)

if __name__ == '__main__':
    app.run(debug=True)