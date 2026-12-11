CC = clang
FUZZ_FLAGS = -g -O1 -fsanitize=fuzzer,address
FRAMEWORKS = -framework IOKit -framework CoreFoundation

all: iosurface_fuzz jpeg_driver_fuzz seed_gen

iosurface_fuzz: iosurface_fuzz.c
	$(CC) $(FUZZ_FLAGS) $(FRAMEWORKS) -o $@ $<

jpeg_driver_fuzz: jpeg_driver_fuzz.c
	$(CC) $(FUZZ_FLAGS) $(FRAMEWORKS) -o $@ $<

seed_gen: seed_gen.c
	$(CC) -o $@ $<

seeds: seed_gen
	mkdir -p seeds
	./seed_gen seeds/

corpus:
	mkdir -p corpus_iosurface corpus_jpeg

run-iosurface: iosurface_fuzz seeds corpus
	./iosurface_fuzz corpus_iosurface seeds -max_len=4096 -jobs=4 -workers=4

run-jpeg: jpeg_driver_fuzz corpus
	mkdir -p seeds_jpeg
	./jpeg_driver_fuzz corpus_jpeg seeds_jpeg -max_len=4096 -jobs=4 -workers=4

clean:
	rm -f iosurface_fuzz jpeg_driver_fuzz seed_gen
	rm -rf corpus_iosurface corpus_jpeg seeds seeds_jpeg

.PHONY: all seeds corpus run-iosurface run-jpeg clean
