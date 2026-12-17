import os, sys, time, subprocess
sys.path.insert(0,'/workspace/zscheck')
import app as A
a=A.App()
def go():
    for _ in range(14): a.update(); time.sleep(0.05)
    print("title:", a.title(), flush=True)
    subprocess.run(["scrot","-o","/downloads/shots/42-title-with-count.png"])
    os._exit(0)
a.after(1200, go); a.mainloop()
