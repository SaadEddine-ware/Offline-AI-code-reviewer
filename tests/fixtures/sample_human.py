# messy human code with typos and inconsistencies
import os, sys, json

TODO: fix this later
password = "hunter2"  # SEC001 should catch this

def foo(x,y,z):
    a = x
    a = x  # self-assignment
    try:
        res = eval(input("enter: "))  # SEC003
    except:
        pass  # BUG002, BUG006
    if x == True:  # BUG008
        pass
    for i in range(len(x)):  # PERF004
        x[i] = x[i].strip().strip()  # PERF002
    return res

class Foo:
    def __init__(self):
        pass  # BUG010
    
    def bar(self, items = []):  # BUG001
        result = []
        [result.append(i) for i in items]  # PERF007
        return result

def broken():
    pass;
    pass;;  # STY002, STY003

x = Foo   # STY008
if None == x:  # BUG011
    pass

os.system("ls " + user_input)  # SEC004
shell = True  # SEC004

# this is a very long line that exceeds the one hundred character limit for testing the line length rule that should trigger when a line goes over one hundred characters in total
