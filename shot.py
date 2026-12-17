import os, sys, time, subprocess
sys.path.insert(0,'/workspace/zsfinal')
import app as A
a=A.App()
def go():
    for _ in range(12): a.update(); time.sleep(0.05)
    print("title:", a.title(), flush=True)
    subprocess.run(["scrot","-o","/downloads/shots/41-merged-2286-title.png"])
    os._exit(0)
a.after(500, go); a.mainloop()
