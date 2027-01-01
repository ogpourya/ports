#include "ports.h"

int main(int argc, char **argv)
{
    return ports_run(argc, argv, stdout, stderr);
}
