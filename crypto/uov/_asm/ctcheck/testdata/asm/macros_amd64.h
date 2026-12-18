// Macros of the fixture of ctcheck. The first branch has no reason.
#define SKIP_UNMARKED(label) JEQ label
#define SKIP_MARKED(label) JEQ label // public: the value is a length
#define SKIP_BLOCK(label) \
	TESTQ AX, AX; \
	JEQ label; /* public: the value is a length */ \
	NOP
#define SKIP_SWALLOWED(label) \
	TESTQ AX, AX; \
	JEQ label // public: the value is a length \

