import random
import customtkinter as ctk
import pyperclip

l = list("abcdefghijklmonpqrstuvwxyz")
u = list("ABCDEFGHIJKLMNOPQRTUVWXYZ")
n = list("0123456789")
c = list("!@#$%^&*()_+-=[]{}|;:,.<>?")

def genp():
    rp = ''.join(random.choice(l + u + n + c) for _ in range(16))
    for char in rp:
        if char in l + u + n + c:
            continue
        else:
            genp()
    plabel.configure(text=rp)
    return rp

def co():
    pyperclip.copy(plabel.cget("text"))

root = ctk.CTk()
root.geometry("200x200+700+300")
root.title("Password Generator")
ctk.set_appearance_mode("dark")
title = ctk.CTkLabel(root, text="Password Generator")
title.pack()
btn = ctk.CTkButton(root, text="Generate", command=genp)
btn.pack()
plabel = ctk.CTkLabel(root, text="")
plabel.pack()
cbtn = ctk.CTkButton(root, text="Copy", command=co)
cbtn.pack()
root.mainloop()
