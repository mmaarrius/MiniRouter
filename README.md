### Subiect 1: Forwarding packets

Se poate observa ca ping-ul de la h0 catre h1, ce trece prin router0 functioneaza corect.
![ping_terminals](include/subiect1_0.png)
In terminalul host-h0 : "1 packet transmitted, 1 received, 0% packet loss, time 0ms"

Capturand momentul cu wireshark pe h0, h1 si cele doua interfete ale routerului, se poate observa ca:
1. Pachetul ICMP este trimis de h0 catre router0, cu adresa IP a lui h1 ca destinatie.
2. Router0 primeste pachetul, verifica adresa destinatie si realizeaza ca trebuie sa-l trimita mai departe catre h1. Pentru a face acest lucru, routerul trebuie sa cunoasca adresa MAC a lui h1, asa ca trimite un pachet ARP catre h1 pentru a afla adresa MAC corespunzatoare adresei IP a lui h1.
3. h1 raspunde cu un pachet ARP Reply, furnizand adresa MAC a lui h1 catre router0.
4. Router0 primeste ARP Reply-ul, actualizeaza tabela ARP si apoi trimite pachetul ICMP catre h1 folosind adresa MAC obtinuta.
5. h1 primeste pachetul ICMP, raspunde cu un pachet ICMP Echo Reply catre router0, care apoi il trimite inapoi catre h0.
![wireshark_capture](include/subiect1_1.png)


#### Subiect 2: Forwarding packets with ARP

In acest caz, se poate observa ca ping-ul anterior de la h0 catre h1, ce trece prin router0 functioneaza corect chiar daca routerul nu are in tabela ARP adresa MAC a lui h1.
O afla in momentul in care routerul trimite un pachet ARP pe interfata r1 catre Broadcast, iar h1 raspunde cu un pachet ARP Reply catre router0, furnizand adresa MAC a lui h1 catre router0. Dupa ce router0 primeste ARP Reply-ul, actualizeaza tabela ARP si apoi trimite pachetul ICMP catre h1 folosind adresa MAC obtinuta.

![wireshark_capture_arp](include/subiect1_1.png)


### Subiect 3

Pentru testarea acestui subiect, am transmis pe rand:
1. Un pachet de la h0 la h3 cu ttl=1, care a fost pierdut deoarece routerul a scazut ttl-ul la 0 si a transmis un pachet ICMP Time Exceeded catre h0.
2. Un pachet de la h0 la 10.0.0.1, care este o destinatie inexistentă, care a fost pierdut deoarece routerul nu a putut gasi o ruta catre destinatie si a transmis un pachet ICMP Destination Unreachable catre h0.
3. Un simplu pachet icmp request de la h0 catre router0 (192.168.0.1), iar router0 a raspuns cu un pachet ICMP Echo Reply catre h0, deoarece adresa destinatie era adresa routerului.

![ping_subiect3](include/subiect3_0.png)
![wireshark_subiect3](include/subiect3_1.png)
![wireshark_subiect3_2](include/subiect3_2.png)