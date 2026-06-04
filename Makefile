all: scanner

scanner:
	gcc -o scanner scanner.c

clean:
	rm -f scanner output/result.xml

run: all
	chmod +x scan.sh
	sudo python3 interface.py
