/* lv: dlopen of the library given; prints whether it loaded (library validation). */
#include <dlfcn.h>
#include <stdio.h>
int
main(int argc, char **argv)
{
	void *h = argc > 1 ? dlopen(argv[1], RTLD_NOW) : NULL;

	printf("dlopen %s\n", h != NULL ? "ok" : dlerror());
	return (h == NULL);
}
