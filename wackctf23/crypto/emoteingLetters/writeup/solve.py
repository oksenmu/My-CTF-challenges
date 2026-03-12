import copy,sys

def replace_word_seperator(word, seperators_with_placement):
        for char, indices  in seperators_with_placement:
            for i in indices:
                temp = list(word)
                temp[i] = char
                word = "".join(temp)
        return word


def update_known(known, pt, ct):
    for p, c in zip(pt, ct):
        known[c] = p

def compear_patterns(word, i, ct):
    for j in range(i+1,len(word)):
        if word[i] == word[j] and ct[i] != ct[j]:
            return False
        if word[i] != word[j] and ct[i] == ct[j]:
            return False
    return True

def check_word(word, known, ct):
    if len(set(ct)) != len(set(word)):
        return False
    for i in range(len(word)):
        if not compear_patterns(word, i, ct):
            return False
    for ct_char, pt_char in zip(ct, word):
        if ct_char in known and known[ct_char] != pt_char:
            return False
    return True


def recursive_word_finder(cipher, recursion_depth, known, words, current, posible, seperator):
    ct = cipher[recursion_depth]
    for word in words[len(ct)]:
        is_valid = check_word(word, known, ct)
        if is_valid and recursion_depth < len(cipher)-1:
            new_known = copy.deepcopy(known)
            update_known(new_known, word, ct)
            new_current = copy.deepcopy(current)
            new_current.append(word)
            recursive_word_finder(cipher, recursion_depth + 1, new_known, words, new_current, posible, seperator)
        elif is_valid and len(set(seperator.join(current + [word]))) == len(set(seperator.join(cipher))):
            new_current = copy.deepcopy(current)
            new_current.append(word)
            posible.append(seperator.join(new_current))

            print(seperator.join(new_current))

def find_posible_maches(ciphertext, known_plaintext, unencrypted_chars, not_accruing_char):

    with open("/home/jo/Documents/CTF/Utils/Crypto/words3.txt", "r") as file:
        words = file.read().split("\n")

    unencrypted_chars = dict([(i,[]) for i in unencrypted_chars])
    for i in range(len(ciphertext)):
        if ciphertext[i] in unencrypted_chars:
            unencrypted_chars[ciphertext[i]].append(i)
            temp = list(ciphertext)
            temp[i] = not_accruing_char
            ciphertext = "".join(temp)

    cipher = ciphertext.split(not_accruing_char)
    words = [
        [word.lower() for word in words if len(word) == i]
        for i in range(1+max([len(i) for i in cipher]))
    ]

    known = {}
    for plain, cipher_text in known_plaintext:
        update_known(known, plain, cipher_text)
    
    posible = []

    recursive_word_finder(cipher, 0, copy.deepcopy(known), words, [], posible, not_accruing_char)

    for pos_i, pos in enumerate(posible):
        posible[pos_i]= replace_word_seperator(pos,unencrypted_chars.items())

    return posible





from output import ct

ct_format = ct.split("{")[0]

known_plaintext = [("wack",ct_format)]

unencrypted_chars = "{}_"
not_accruing_char = "."


posible_flags = find_posible_maches(ct,known_plaintext,unencrypted_chars,not_accruing_char)
for posible_flag in posible_flags:
    print(posible_flag)
