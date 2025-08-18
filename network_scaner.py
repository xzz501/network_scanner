import  scapy.all as sc
from numpy.f2py.crackfortran import verbose


def scaner():
    arp_rec=sc.ARP(pdst="192.168.1.1/24")
    arp_brodo=sc.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_masg=arp_brodo/arp_rec
    answard=sc.srp(arp_masg,timeout=1)[0]
    lis=[]
    for ans in answard:
        decs={"ip":ans[1].psrc,"mac":ans[1].hwsrc}
        lis.append(decs)
    return lis

la=scaner()
print(la)


