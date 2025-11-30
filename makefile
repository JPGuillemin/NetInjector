

# name: makefile
# this file is part of the "Net Injector" project. 
# Copyright (C) 2002 by Jean Philippe GUILLEMIN <jp.guillemin@free.fr>
# license: This software is under GPL version 2 of license
# date: 04 17 2003
# rev: 0.8

HEADERS = neti.h

OBJECTS = utils.o parse.o udp.o tcp.o icmp.o lookup.o listen.o getif_ip.o main.o getout_ip.o promisc.o getif_name.o

INSPATH = /usr/sbin/

SOURCEPATH = ./

SCRIPTPATH = $(SOURCEPATH)scripts/

BIN = neti

$(BIN) : $(HEADERS) $(OBJECTS)
	gcc -g -Wall -o $(BIN) $(OBJECTS)

utils.o : udp.c
	gcc -g -Wall -c utils.c
parse.o : parse.c
	gcc -g -Wall -c parse.c
udp.o : udp.c
	gcc -g -Wall -c udp.c
tcp.o : tcp.c
	gcc -g -Wall -c tcp.c
main.o : main.c
	gcc -g -Wall -c main.c
lookup.o : lookup.c
	gcc -g -Wall -c lookup.c
listen.o : listen.c
	gcc -g -Wall -c listen.c
icmp.o : icmp.c
	gcc -g -Wall -c icmp.c
getif_ip.o : getif_ip.c
	gcc -g -Wall -c getif_ip.c
getout_ip.o : getout_ip.c
	gcc -g -Wall -c getout_ip.c
promisc.o : promisc.c
	gcc -g -Wall -c promisc.c
getif_name.o : getif_name.c
	gcc -g -Wall -c getif_name.c

install : $(BIN) $(SCRIPTPATH)
	chmod 755 $(SOURCEPATH)$(BIN)
	chmod 755 $(SCRIPTPATH)*.ng
	strip $(SOURCEPATH)$(BIN)
	cp -f $(SOURCEPATH)$(BIN) $(INSPATH)
	cp -f $(SCRIPTPATH)*.ng $(INSPATH)

uninstall : $(INSPATH)$(BIN)
	rm -f $(INSPATH)$(BIN)
	rm -f $(INSPATH)*.ng


clean :
	rm -f $(SOURCEPATH)*.o

	
