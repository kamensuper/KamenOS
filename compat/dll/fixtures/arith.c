/* CRT-free test DLL. The volatile pointer requires a real DIR64 relocation
 * when the loader chooses a base other than the preferred ImageBase. */
static const unsigned bias = 2;
static const unsigned *volatile addend = &bias;
unsigned AddBias(unsigned value) { return value + *addend; }
unsigned DoubleValue(unsigned value) { return value * 2; }
unsigned TripleValue(unsigned value) { return value * 3; }
