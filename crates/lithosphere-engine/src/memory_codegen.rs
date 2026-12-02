//! Defined C ABI for private logical memory. Target addresses are never host pointers.
pub(crate) const DECLARATIONS: &str = r#"
struct litho_region { uint64_t start, size; uint8_t *bytes; uint64_t writable; };
struct litho_memory { struct litho_region *regions; uint64_t region_count, fault; };
static inline int litho_canonical(uint64_t a) { return a <= UINT64_C(0x7fffffffffff) || a >= UINT64_C(0xffff800000000000); }
static inline int litho_memory_valid(struct litho_memory *m) {
    if (!m || m->fault) return 0;
    if (m->region_count > 256 || (m->region_count && !m->regions)) { m->fault=1; return 0; }
    uint64_t total=0;
    for (uint64_t i=0;i<m->region_count;i++) {
        struct litho_region *r=&m->regions[i];
        if (!r->bytes || !r->size || r->size > UINT64_C(1048576)-total || r->start > UINT64_MAX-r->size || !litho_canonical(r->start) || !litho_canonical(r->start+r->size-1)) { m->fault=1; return 0; }
        total += r->size;
        for (uint64_t j=0;j<i;j++) {
            struct litho_region *s=&m->regions[j];
            if (r->start < s->start+s->size && s->start < r->start+r->size) { m->fault=1; return 0; }
        }
    }
    return 1;
}
static inline uint8_t *litho_locate(struct litho_memory *m,uint64_t address,int write) {
    if (!litho_canonical(address)) { m->fault=1; return (uint8_t*)0; }
    for (uint64_t i=0;i<m->region_count;i++) {
        struct litho_region *r=&m->regions[i];
        if (address >= r->start && address-r->start < r->size) {
            if (write && !r->writable) { m->fault=1; return (uint8_t*)0; }
            return r->bytes+(address-r->start);
        }
    }
    m->fault=1; return (uint8_t*)0;
}
static inline uint64_t litho_load(struct litho_memory *m,uint64_t address,unsigned width) {
    uint8_t *p[8]; unsigned size=width/8;
    if ((width!=8 && width!=16 && width!=32 && width!=64) || address>UINT64_MAX-(size-1)) { m->fault=1; return 0; }
    for (unsigned i=0;i<size;i++) { p[i]=litho_locate(m,address+i,0); if (m->fault) return 0; }
    uint64_t value=0; for (unsigned i=0;i<size;i++) value |= (uint64_t)*p[i] << (8*i);
    return value;
}
static inline void litho_store(struct litho_memory *m,uint64_t address,unsigned width,uint64_t value) {
    uint8_t *p[8]; unsigned size=width/8;
    if ((width!=8 && width!=16 && width!=32 && width!=64) || address>UINT64_MAX-(size-1)) { m->fault=1; return; }
    for (unsigned i=0;i<size;i++) { p[i]=litho_locate(m,address+i,1); if (m->fault) return; }
    for (unsigned i=0;i<size;i++) *p[i]=(uint8_t)(value >> (8*i));
}
"#;
pub(crate) const MACHINE_DECLARATION:&str="\nstruct litho_context { uint64_t vector_bits[32][8], vector_defined[32][8]; uint32_t mxcsr, mxcsr_defined; };\nstruct litho_machine { struct litho_memory memory; uint64_t registers[16], return_target; struct litho_context *context; };\n";

pub(crate) const CONTEXT_HELPERS: &str = r#"
static inline int litho_context_valid(struct litho_machine *ctx,uint64_t *fault) {
    if (*fault) return 0;
    if (!ctx->context) return 1;
    if (ctx->context->mxcsr_defined>1 || (!ctx->context->mxcsr_defined && ctx->context->mxcsr)) { *fault=11; return 0; }
    if (ctx->context->mxcsr_defined && (ctx->context->mxcsr & ~UINT32_C(0xffff))) { *fault=9; return 0; }
    for(unsigned reg=0;reg<32;reg++) for(unsigned word=0;word<8;word++) {
        if(ctx->context->vector_bits[reg][word] & ~ctx->context->vector_defined[reg][word]) { *fault=11; return 0; }
    }
    return 1;
}
static inline int litho_context_ready(struct litho_machine *ctx,uint64_t *fault) {
    if (*fault) return 0;
    if (!ctx->context) { *fault=8; return 0; }
    return 1;
}
static inline void litho_context_copy(struct litho_machine *ctx,uint64_t *fault,unsigned destination,unsigned source,unsigned destination_offset,unsigned source_offset,unsigned width) {
    if(*fault) return;
    if(destination>=32 || source>=32 || width>512 || destination_offset>512-width || source_offset>512-width) { *fault=11; return; }
    if(!width) return;
    if(!litho_context_ready(ctx,fault)) return;
    uint64_t bits[8],defined[8];
    for(unsigned i=0;i<8;i++) {bits[i]=ctx->context->vector_bits[source][i];defined[i]=ctx->context->vector_defined[source][i];}
    for(unsigned bit=0;bit<width;bit++) {
        unsigned from=source_offset+bit,to=destination_offset+bit,word=to/64;
        uint64_t src=UINT64_C(1)<<(from%64),dst=UINT64_C(1)<<(to%64);
        ctx->context->vector_bits[destination][word]=(ctx->context->vector_bits[destination][word]&~dst)|((bits[from/64]&src)?dst:0);
        ctx->context->vector_defined[destination][word]=(ctx->context->vector_defined[destination][word]&~dst)|((defined[from/64]&src)?dst:0);
    }
}
static inline uint64_t litho_context_read(struct litho_machine *ctx,uint64_t *fault,unsigned reg,unsigned offset,unsigned width) {
    if (!litho_context_ready(ctx,fault)) return 0;
    if (reg>=32 || width<1 || width>64 || offset>512-width) { *fault=11; return 0; }
    uint64_t value=0; unsigned done=0;
    while (done<width) {
        unsigned pos=offset+done, word=pos/64, bit=pos%64, n=width-done;
        if(n>64-bit) n=64-bit;
        uint64_t mask=litho_mask(n);
        if (((ctx->context->vector_defined[reg][word]>>bit)&mask)!=mask) { *fault=8; return 0; }
        value |= ((ctx->context->vector_bits[reg][word]>>bit)&mask)<<done;
        done+=n;
    }
    return value;
}
static inline void litho_context_write(struct litho_machine *ctx,uint64_t *fault,unsigned reg,unsigned offset,unsigned width,uint64_t value) {
    if (!litho_context_ready(ctx,fault)) return;
    if (reg>=32 || width<1 || width>64 || offset>512-width) { *fault=11; return; }
    unsigned done=0;
    while(done<width) {
        unsigned pos=offset+done, word=pos/64, bit=pos%64, n=width-done;
        if(n>64-bit) n=64-bit;
        uint64_t mask=litho_mask(n)<<bit;
        ctx->context->vector_bits[reg][word]=(ctx->context->vector_bits[reg][word]&~mask)|(((value>>done)&litho_mask(n))<<bit);
        ctx->context->vector_defined[reg][word]|=mask;
        done+=n;
    }
}
static inline void litho_context_zero(struct litho_machine *ctx,uint64_t *fault,unsigned reg,unsigned start,unsigned end) {
    if (*fault) return;
    if(reg>=32 || start>end || end>512) { *fault=11; return; }
    if(start==end) return;
    if (!litho_context_ready(ctx,fault)) return;
    while(start<end) { unsigned n=end-start; if(n>64) n=64; litho_context_write(ctx,fault,reg,start,n,0); start+=n; }
}
static inline uint64_t litho_mxcsr_read(struct litho_machine *ctx,uint64_t *fault) {
    if (!litho_context_ready(ctx,fault)) return 0;
    if (!ctx->context->mxcsr_defined) { *fault=8; return 0; }
    return ctx->context->mxcsr;
}
static inline void litho_mxcsr_write(struct litho_machine *ctx,uint64_t *fault,uint64_t value) {
    if (!litho_context_ready(ctx,fault)) return;
    if (value & ~UINT64_C(0xffff)) { *fault=9; return; }
    ctx->context->mxcsr=(uint32_t)value; ctx->context->mxcsr_defined=1;
}
"#;

pub(crate) const SYSTEM_HELPERS: &str = r#"
extern uint32_t lithosphere_syscall_v1(void *,uint64_t);
static inline void litho_syscall(struct litho_machine *ctx,uint64_t *fault,uint64_t continuation) {
    if(*fault||ctx->memory.fault)return;uint32_t error=lithosphere_syscall_v1(ctx,continuation);if(ctx->memory.fault)return;if(error)*fault=error==1?14:error==2?15:16;
}
"#;

pub(crate) const NEON_HELPERS: &str = r#"
extern uint32_t lithosphere_neon_v1(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,const uint64_t*,const uint64_t*,uint64_t*,uint64_t*);
static inline void litho_neon(struct litho_machine *ctx,uint64_t *fault,unsigned operation,unsigned bits,unsigned lane,unsigned destination,unsigned count,const unsigned *sources){
    if(!litho_context_ready(ctx,fault))return;
    if(destination>=32 || !count || count>5 || !sources){*fault=21;return;}
    uint64_t words[10],defined[10],output[2],known[2];
    for(unsigned i=0;i<count;i++){if(sources[i]>=32){*fault=21;return;}for(unsigned w=0;w<2;w++){words[2*i+w]=ctx->context->vector_bits[sources[i]][w];defined[2*i+w]=ctx->context->vector_defined[sources[i]][w];}}
    uint32_t error=lithosphere_neon_v1(operation,bits,lane,count,count>=2&&sources[0]==sources[1],words,defined,output,known);
    if(error){*fault=error==2?22:21;return;}
    for(unsigned w=0;w<2;w++){ctx->context->vector_bits[destination][w]=output[w];ctx->context->vector_defined[destination][w]=known[w];}
}
"#;
pub(crate) const TRAP_HELPERS: &str = r#"
static inline void litho_trap(uint64_t *fault,unsigned category){if(!*fault)*fault=17+category;}
"#;
pub(crate) const ATOMIC_HELPERS: &str = r#"
struct lithosphere_atomic_outcome_v1 { uint64_t old; uint32_t error,reserved; };
extern struct lithosphere_atomic_outcome_v1 lithosphere_atomic_v1(uint32_t,uint32_t,uint8_t *const*,uint64_t,uint64_t);
static inline uint64_t litho_atomic(struct litho_machine *ctx,uint64_t *fault,unsigned operation,unsigned width,uint64_t address,uint64_t operand,uint64_t expected) {
    if(*fault || ctx->memory.fault)return 0;
    if(operation>2 || (width!=8 && width!=16 && width!=32 && width!=64)){*fault=11;return 0;}
    unsigned bytes=width/8;uint8_t *positions[8];
    if(address>UINT64_MAX-(bytes-1)){ctx->memory.fault=1;return 0;}
    for(unsigned i=0;i<bytes;i++){positions[i]=litho_locate(&ctx->memory,address+i,1);if(ctx->memory.fault)return 0;}
    struct lithosphere_atomic_outcome_v1 result=lithosphere_atomic_v1(operation,width,positions,operand,expected);
    if(result.error || result.reserved){*fault=11;return 0;}return result.old;
}
"#;
pub(crate) const FENCE_HELPERS: &str = r#"
extern uint32_t lithosphere_fence_v1(uint32_t);
static inline void litho_fence(uint64_t *fault,unsigned kind) {if(!*fault && lithosphere_fence_v1(kind))*fault=11;}
"#;
pub(crate) const FP_INTRINSIC_HELPERS: &str = r#"
struct lithosphere_fp_intrinsic_outcome_v1 { uint64_t bits; uint32_t mxcsr,error; };
extern struct lithosphere_fp_intrinsic_outcome_v1 lithosphere_fp_intrinsic_v1(uint32_t,uint32_t,uint32_t,uint64_t,uint64_t,uint32_t);
static inline uint64_t litho_fp_intrinsic(uint64_t *fault,unsigned operation,unsigned source,unsigned destination,unsigned status,uint64_t left,uint64_t right,uint64_t mxcsr) {
    if (*fault) return 0;
    if (mxcsr & ~UINT64_C(0xffff)) { *fault=9; return 0; }
    struct lithosphere_fp_intrinsic_outcome_v1 result=lithosphere_fp_intrinsic_v1(operation,source,destination,left,right,(uint32_t)mxcsr);
    if(result.error) { *fault=result.error==2?9:result.error==3?10:11; return 0; }
    return status?result.mxcsr:result.bits;
}
"#;
pub(crate) const FP_HELPERS: &str = r#"
struct lithosphere_fp_outcome_v1 { uint64_t bits; uint32_t mxcsr,error; };
extern struct lithosphere_fp_outcome_v1 lithosphere_fp_v1(uint32_t,uint32_t,uint64_t,uint64_t,uint32_t);
static inline uint64_t litho_float(uint64_t *fault,unsigned format,unsigned operation,unsigned status,uint64_t left,uint64_t right,uint64_t mxcsr) {
    if (*fault) return 0;
    if (mxcsr & ~UINT64_C(0xffff)) { *fault=9; return 0; }
    struct lithosphere_fp_outcome_v1 result=lithosphere_fp_v1(format,operation,left,right,(uint32_t)mxcsr);
    if(result.error) { *fault=result.error==2?9:result.error==3?10:11; return 0; }
    return status?result.mxcsr:result.bits;
}
"#;

/// Emitted only for programs containing packed effects; unrelated exports stay
/// byte-identical. All shifts are 0..63 and carries are small unsigned values.
pub(crate) const PACKED_HELPERS: &str = r"
static inline unsigned litho_packed_possibility(uint64_t bits,uint64_t defined,unsigned bit) {
    uint64_t mask=UINT64_C(1)<<bit;
    return !(defined&mask)?3u:(bits&mask)?2u:1u;
}
static inline void litho_context_packed(struct litho_machine *ctx,uint64_t *fault,unsigned destination,unsigned source,unsigned operation,unsigned lane_width) {
    if(*fault) return;
    if(destination>=32 || source>=32 || operation>5 || (lane_width!=8 && lane_width!=16 && lane_width!=32 && lane_width!=64)) { *fault=11; return; }
    if(!litho_context_ready(ctx,fault)) return;
    uint64_t left[2],right[2],lk[2],rk[2],bits[2]={0,0},known[2]={0,0};
    for(unsigned i=0;i<2;i++) {left[i]=ctx->context->vector_bits[destination][i];right[i]=ctx->context->vector_bits[source][i];lk[i]=ctx->context->vector_defined[destination][i];rk[i]=ctx->context->vector_defined[source][i];}
    for(unsigned base=0;base<128;base+=lane_width) {
        unsigned carries=operation==5?2u:1u;
        for(unsigned bit=0;bit<lane_width;bit++) {
            unsigned pos=base+bit,word=pos/64,shift=pos%64;
            unsigned aa=litho_packed_possibility(left[word],lk[word],shift),bb=litho_packed_possibility(right[word],rk[word],shift),results=0,next=0;
            for(unsigned a=0;a<2;a++) for(unsigned b=0;b<2;b++) {
                if(!(aa&(1u<<a)) || !(bb&(1u<<b)) || (destination==source && a!=b)) continue;
                if(operation>=4) {
                    for(unsigned carry=0;carry<2;carry++) if(carries&(1u<<carry)) {
                        unsigned sum=a+(operation==5?1u-b:b)+carry;
                        results|=1u<<(sum&1u);next|=1u<<(sum>>1);
                    }
                } else {
                    unsigned value=operation==0?(a&b):operation==1?(a|b):operation==2?(a^b):((1u-a)&b);
                    results|=1u<<value;
                }
            }
            if(results==1 || results==2) {known[word]|=UINT64_C(1)<<shift;if(results==2) bits[word]|=UINT64_C(1)<<shift;}
            carries=next;
        }
    }
    for(unsigned i=0;i<2;i++) {ctx->context->vector_bits[destination][i]=bits[i];ctx->context->vector_defined[destination][i]=known[i];}
}
";

/// Only programs using the newly supported shuffle/reduction emit these helpers.
pub(crate) const REARRANGE_HELPERS: &str = r"
static inline void litho_rearrange_words(const uint64_t left[2],const uint64_t lk[2],const uint64_t right[2],const uint64_t rk[2],unsigned operation,unsigned same,uint64_t bits[2],uint64_t known[2]) {
    bits[0]=bits[1]=known[0]=known[1]=0;
    if(operation==11) {
        for(unsigned half=0;half<2;half++) for(unsigned lane=0;lane<8;lane++) {
            const uint64_t *input=half?right:left,*defined=half?rk:lk;
            unsigned at=(lane%4)*16;
            uint64_t value=(input[lane/4]>>at)&65535u,k=(defined[lane/4]>>at)&65535u,maximum=value|((~k)&65535u);
            int low=!(k&32768u)?(int)value-32768:(value&32768u)?(int)value-65536:(int)value;
            int high=!(k&32768u)?(int)(value|((~k)&32767u)):(value&32768u)?(int)maximum-65536:(int)maximum;
            unsigned lo=low<0?0u:low>255?255u:(unsigned)low,hi=high<0?0u:high>255?255u:(unsigned)high;
            unsigned different=lo^hi;different|=different>>1;different|=different>>2;different|=different>>4;
            uint64_t mask=(~different)&255u;
            bits[half]|=((uint64_t)lo&mask)<<(lane*8);known[half]|=mask<<(lane*8);
        }
        return;
    }
    if(operation>=256) {
        unsigned control=operation-256;
        for(unsigned destination=0;destination<4;destination++) {
            unsigned source=(control>>(2*destination))&3u,shift=(source%2)*32,dshift=(destination%2)*32;
            bits[destination/2]|=((right[source/2]>>shift)&UINT64_C(0xffffffff))<<dshift;
            known[destination/2]|=((rk[source/2]>>shift)&UINT64_C(0xffffffff))<<dshift;
        }
        return;
    }
    for(unsigned half=0;half<2;half++) {
        uint64_t low=0,high=0;
        if(!same) for(unsigned byte=0;byte<8;byte++) {
            unsigned shift=byte*8;
            uint64_t a=(left[half]>>shift)&255u,b=(right[half]>>shift)&255u;
            uint64_t amax=a|((~(lk[half]>>shift))&255u),bmax=b|((~(rk[half]>>shift))&255u);
            uint64_t first=a>bmax?a-bmax:0,second=b>amax?b-amax:0;
            low+=first>second?first:second;
            first=amax>b?amax-b:b-amax;second=bmax>a?bmax-a:a-bmax;
            high+=first>second?first:second;
        }
        uint64_t differing=low^high;
        for(unsigned shift=1;shift<=32;shift*=2)differing|=differing>>shift;
        known[half]=~differing;bits[half]=low&known[half];
    }
}
static inline void litho_context_rearrange(struct litho_machine *ctx,uint64_t *fault,unsigned destination,unsigned source,unsigned operation,unsigned lane_width) {
    if(*fault)return;
    if(destination>=32||source>=32||!((operation==10&&lane_width==8)||(operation==11&&lane_width==16)||(operation>=256&&operation<=511&&lane_width==32))) {*fault=11;return;}
    if(!litho_context_ready(ctx,fault))return;
    uint64_t left[2],lk[2],right[2],rk[2],bits[2],known[2];
    for(unsigned i=0;i<2;i++){left[i]=ctx->context->vector_bits[destination][i];lk[i]=ctx->context->vector_defined[destination][i];right[i]=ctx->context->vector_bits[source][i];rk[i]=ctx->context->vector_defined[source][i];}
    litho_rearrange_words(left,lk,right,rk,operation,destination==source,bits,known);
    for(unsigned i=0;i<2;i++){ctx->context->vector_bits[destination][i]=bits[i];ctx->context->vector_defined[destination][i]=known[i];}
}
static inline void litho_context_rearrange_memory(struct litho_machine *ctx,uint64_t *fault,unsigned destination,uint64_t address,unsigned operation,unsigned lane_width) {
    if(*fault)return;
    if(destination>=32||!((operation==10&&lane_width==8)||(operation==11&&lane_width==16)||(operation>=256&&operation<=511&&lane_width==32))) {*fault=11;return;}
    uint64_t right[2];if(!litho_packed_memory_read(ctx,fault,address,right))return;
    if(!litho_context_ready(ctx,fault))return;
    uint64_t left[2],lk[2],rk[2]={UINT64_MAX,UINT64_MAX},bits[2],known[2];
    for(unsigned i=0;i<2;i++){left[i]=ctx->context->vector_bits[destination][i];lk[i]=ctx->context->vector_defined[destination][i];}
    litho_rearrange_words(left,lk,right,rk,operation,0,bits,known);
    for(unsigned i=0;i<2;i++){ctx->context->vector_bits[destination][i]=bits[i];ctx->context->vector_defined[destination][i]=known[i];}
}
";

pub(crate) const BYTE_SHUFFLE_HELPERS: &str = r"
static inline void litho_byte_shuffle_words(const uint64_t table[2],const uint64_t tk[2],const uint64_t index[2],const uint64_t ik[2],uint64_t bits[2],uint64_t known[2]) {
    bits[0]=bits[1]=known[0]=known[1]=0;
    for(unsigned byte=0;byte<16;byte++) {
        unsigned shift=(byte%8)*8;
        uint64_t control=(index[byte/8]>>shift)&255u,k=(ik[byte/8]>>shift)&255u,value=0,mask=255;
        unsigned found=(!(k&128u)||(control&128u))?1u:0u;
        if(!(k&128u)||!(control&128u)) for(unsigned candidate=0;candidate<16;candidate++) {
            if((((uint64_t)candidate^control)&k&15u)!=0)continue;
            uint64_t v=(table[candidate/8]>>((candidate%8)*8))&255u,m=(tk[candidate/8]>>((candidate%8)*8))&255u;
            if(!found){value=v&m;mask=m;found=1;}else{mask&=m&~(value^v);value&=mask;}
        }
        bits[byte/8]|=value<<shift;known[byte/8]|=mask<<shift;
    }
}
static inline void litho_context_byte_shuffle(struct litho_machine *ctx,uint64_t *fault,unsigned destination,unsigned source,unsigned operation,unsigned lane_width) {
    if(*fault)return;
    if(destination>=32||source>=32||operation!=12||lane_width!=8){*fault=11;return;}
    if(!litho_context_ready(ctx,fault))return;
    uint64_t table[2],tk[2],index[2],ik[2],bits[2],known[2];
    for(unsigned i=0;i<2;i++){table[i]=ctx->context->vector_bits[destination][i];tk[i]=ctx->context->vector_defined[destination][i];index[i]=ctx->context->vector_bits[source][i];ik[i]=ctx->context->vector_defined[source][i];}
    litho_byte_shuffle_words(table,tk,index,ik,bits,known);
    for(unsigned i=0;i<2;i++){ctx->context->vector_bits[destination][i]=bits[i];ctx->context->vector_defined[destination][i]=known[i];}
}
static inline void litho_context_byte_shuffle_memory(struct litho_machine *ctx,uint64_t *fault,unsigned destination,uint64_t address,unsigned operation,unsigned lane_width) {
    if(*fault)return;
    if(destination>=32||operation!=12||lane_width!=8){*fault=11;return;}
    uint64_t index[2];if(!litho_packed_memory_read(ctx,fault,address,index))return;
    if(!litho_context_ready(ctx,fault))return;
    uint64_t table[2],tk[2],ik[2]={UINT64_MAX,UINT64_MAX},bits[2],known[2];
    for(unsigned i=0;i<2;i++){table[i]=ctx->context->vector_bits[destination][i];tk[i]=ctx->context->vector_defined[destination][i];}
    litho_byte_shuffle_words(table,tk,index,ik,bits,known);
    for(unsigned i=0;i<2;i++){ctx->context->vector_bits[destination][i]=bits[i];ctx->context->vector_defined[destination][i]=known[i];}
}
";

pub(crate) const PACKED_SHIFT_HELPERS: &str = r"
static inline void litho_context_shift(struct litho_machine *ctx,uint64_t *fault,unsigned reg,unsigned operation,unsigned lane_width,unsigned count) {
    if(*fault) return;
    if(reg>=32 || operation>2 || count>255 || (lane_width!=16 && lane_width!=32 && lane_width!=64) || (operation==2 && lane_width==64)) {*fault=11;return;}
    if(!litho_context_ready(ctx,fault)) return;
    uint64_t input[2],defined[2],output[2]={0,0},known[2]={UINT64_MAX,UINT64_MAX};
    for(unsigned word=0;word<2;word++){input[word]=ctx->context->vector_bits[reg][word];defined[word]=ctx->context->vector_defined[reg][word];}
    for(unsigned base=0;base<128;base+=lane_width) for(unsigned bit=0;bit<lane_width;bit++) {
        unsigned from=0,copy=1;
        if(operation==0) {if(bit<count)copy=0;else from=bit-count;}
        else if(operation==1) {from=bit+count;if(from>=lane_width)copy=0;}
        else {from=bit+count;if(from>=lane_width)from=lane_width-1;}
        if(copy) {unsigned pos=base+bit,source=base+from;uint64_t mask=UINT64_C(1)<<(pos%64),source_mask=UINT64_C(1)<<(source%64);
            if(input[source/64]&source_mask)output[pos/64]|=mask;
            if(!(defined[source/64]&source_mask))known[pos/64]&=~mask;
        }
    }
    for(unsigned word=0;word<2;word++){ctx->context->vector_bits[reg][word]=output[word];ctx->context->vector_defined[reg][word]=known[word];}
}
";

pub(crate) const VECTOR_MEMORY_HELPERS: &str = r"
static inline void litho_context_transfer(struct litho_machine *ctx,uint64_t *fault,unsigned reg,uint64_t address,unsigned store,unsigned aligned) {
    if(*fault || ctx->memory.fault) return;
    if(reg>=32 || store>1 || aligned>1) {*fault=11;return;}
    if(aligned && (address&15)) {*fault=12;return;}
    if(address>UINT64_MAX-15) {ctx->memory.fault=1;return;}
    uint8_t *positions[16];
    for(unsigned i=0;i<16;i++) {positions[i]=litho_locate(&ctx->memory,address+i,(int)store);if(ctx->memory.fault)return;}
    if(store) {
        uint64_t low=litho_context_read(ctx,fault,reg,0,64);if(*fault)return;
        uint64_t high=litho_context_read(ctx,fault,reg,64,64);if(*fault)return;
        for(unsigned i=0;i<16;i++)*positions[i]=(uint8_t)((i<8?low:high)>>((i%8)*8));
    } else {
        uint64_t words[2]={0,0};for(unsigned i=0;i<16;i++)words[i/8]|=(uint64_t)*positions[i]<<((i%8)*8);
        if(!litho_context_ready(ctx,fault))return;
        litho_context_write(ctx,fault,reg,0,64,words[0]);litho_context_write(ctx,fault,reg,64,64,words[1]);
    }
}
";

// New input helpers are emitted only for these effects. Accepted exports without
// them keep their existing text; all temporary operands are private snapshots.
pub(crate) const PACKED_READ_HELPERS: &str = r"
static inline int litho_packed_memory_read(struct litho_machine *ctx,uint64_t *fault,uint64_t address,uint64_t words[2]) {
    if(*fault || ctx->memory.fault) return 0;
    if(address&15) {*fault=12;return 0;}
    if(address>UINT64_MAX-15) {ctx->memory.fault=1;return 0;}
    uint8_t *positions[16];
    for(unsigned i=0;i<16;i++) {positions[i]=litho_locate(&ctx->memory,address+i,0);if(ctx->memory.fault)return 0;}
    words[0]=0;words[1]=0;
    for(unsigned i=0;i<16;i++) words[i/8]|=(uint64_t)*positions[i]<<((i%8)*8);
    return 1;
}
";
pub(crate) const PACKED_MEMORY_HELPERS: &str = r"
static inline void litho_context_packed_memory(struct litho_machine *ctx,uint64_t *fault,unsigned destination,uint64_t address,unsigned operation,unsigned lane_width) {
    if(destination>=32 || operation>5 || (lane_width!=8 && lane_width!=16 && lane_width!=32 && lane_width!=64)) {*fault=11;return;}
    uint64_t right[2];if(!litho_packed_memory_read(ctx,fault,address,right))return;
    if(!litho_context_ready(ctx,fault))return;
    uint64_t left[2],lk[2],bits[2]={0,0},known[2]={0,0};
    for(unsigned i=0;i<2;i++) {left[i]=ctx->context->vector_bits[destination][i];lk[i]=ctx->context->vector_defined[destination][i];}
    for(unsigned base=0;base<128;base+=lane_width) {
        unsigned carries=operation==5?2u:1u;
        for(unsigned bit=0;bit<lane_width;bit++) {
            unsigned pos=base+bit,word=pos/64,shift=pos%64;
            unsigned aa=litho_packed_possibility(left[word],lk[word],shift),b=(unsigned)((right[word]>>shift)&1u),results=0,next=0;
            for(unsigned a=0;a<2;a++) {
                if(!(aa&(1u<<a))) continue;
                if(operation>=4) {
                    for(unsigned carry=0;carry<2;carry++) if(carries&(1u<<carry)) {
                        unsigned sum=a+(operation==5?1u-b:b)+carry;
                        results|=1u<<(sum&1u);next|=1u<<(sum>>1);
                    }
                } else {
                    unsigned value=operation==0?(a&b):operation==1?(a|b):operation==2?(a^b):((1u-a)&b);
                    results|=1u<<value;
                }
            }
            if(results==1 || results==2) {known[word]|=UINT64_C(1)<<shift;if(results==2) bits[word]|=UINT64_C(1)<<shift;}
            carries=next;
        }
    }
    for(unsigned i=0;i<2;i++) {ctx->context->vector_bits[destination][i]=bits[i];ctx->context->vector_defined[destination][i]=known[i];}
}
";
pub(crate) const DYNAMIC_SHIFT_HELPERS: &str = r"
static inline void litho_context_shift_count(struct litho_machine *ctx,uint64_t *fault,unsigned reg,unsigned operation,unsigned lane_width,uint64_t count) {
    litho_context_shift(ctx,fault,reg,operation,lane_width,(unsigned)(count>64?64:count));
}
static inline void litho_context_shift_memory(struct litho_machine *ctx,uint64_t *fault,unsigned reg,uint64_t address,unsigned operation,unsigned lane_width) {
    uint64_t words[2];if(!litho_packed_memory_read(ctx,fault,address,words))return;
    litho_context_shift_count(ctx,fault,reg,operation,lane_width,words[0]);
}
";

pub(crate) const SATURATION_HELPERS: &str = r"
static inline void litho_saturating_bounds(uint64_t bits,uint64_t known,unsigned width,unsigned is_signed,int64_t *minimum,int64_t *maximum) {
    uint64_t mask=(UINT64_C(1)<<width)-1,sign=UINT64_C(1)<<(width-1),value=bits&known&mask,unknown=(~known)&mask;
    if(is_signed) {
        uint64_t a=value|(unknown&sign),b=value|(unknown&~sign);
        *minimum=(int64_t)a-((a&sign)?(INT64_C(1)<<width):0);
        *maximum=(int64_t)b-((b&sign)?(INT64_C(1)<<width):0);
    } else {*minimum=(int64_t)value;*maximum=(int64_t)(value|unknown);}
}
static inline int64_t litho_saturating_clamp(int64_t value,int64_t lo,int64_t hi) {return value<lo?lo:value>hi?hi:value;}
static inline void litho_saturating128(const uint64_t left[2],const uint64_t lk[2],const uint64_t right[2],const uint64_t rk[2],uint64_t output[2],uint64_t known[2],unsigned operation,unsigned width,unsigned same) {
    uint64_t mask=(UINT64_C(1)<<width)-1;unsigned is_signed=(operation==6 || operation==8),subtract=operation>=8;
    output[0]=0;output[1]=0;known[0]=0;known[1]=0;
    for(unsigned base=0;base<128;base+=width) {
        unsigned word=base/64,offset=base%64;uint64_t bits=0,defined=mask;
        if(!(same && subtract)) {
            int64_t amin,amax,bmin,bmax;
            litho_saturating_bounds(left[word]>>offset,lk[word]>>offset,width,is_signed,&amin,&amax);
            litho_saturating_bounds(right[word]>>offset,rk[word]>>offset,width,is_signed,&bmin,&bmax);
            int64_t lo=is_signed?-(INT64_C(1)<<(width-1)):0,hi=is_signed?(INT64_C(1)<<(width-1))-1:(int64_t)mask;
            uint64_t a=(uint64_t)litho_saturating_clamp(subtract?amin-bmax:amin+bmin,lo,hi)&mask,b=(uint64_t)litho_saturating_clamp(subtract?amax-bmin:amax+bmax,lo,hi)&mask,difference=a^b,unknown=0;
            while(difference){unknown=(unknown<<1)|1;difference>>=1;}
            defined=mask&~unknown;bits=a&defined;
        }
        output[word]|=bits<<offset;known[word]|=defined<<offset;
    }
}
static inline void litho_context_saturating(struct litho_machine *ctx,uint64_t *fault,unsigned destination,unsigned source,unsigned operation,unsigned width) {
    if(*fault)return;
    if(destination>=32 || source>=32 || operation<6 || operation>9 || (width!=8 && width!=16)){*fault=11;return;}
    if(!litho_context_ready(ctx,fault))return;
    uint64_t left[2],right[2],lk[2],rk[2],bits[2],known[2];
    for(unsigned i=0;i<2;i++){left[i]=ctx->context->vector_bits[destination][i];lk[i]=ctx->context->vector_defined[destination][i];right[i]=ctx->context->vector_bits[source][i];rk[i]=ctx->context->vector_defined[source][i];}
    litho_saturating128(left,lk,right,rk,bits,known,operation,width,destination==source);
    for(unsigned i=0;i<2;i++){ctx->context->vector_bits[destination][i]=bits[i];ctx->context->vector_defined[destination][i]=known[i];}
}
";
pub(crate) const SATURATION_MEMORY_HELPERS: &str = r"
static inline void litho_context_saturating_memory(struct litho_machine *ctx,uint64_t *fault,unsigned destination,uint64_t address,unsigned operation,unsigned width) {
    if(*fault)return;
    if(destination>=32 || operation<6 || operation>9 || (width!=8 && width!=16)){*fault=11;return;}
    uint64_t right[2];if(!litho_packed_memory_read(ctx,fault,address,right))return;
    if(!litho_context_ready(ctx,fault))return;
    uint64_t left[2],lk[2],rk[2]={UINT64_MAX,UINT64_MAX},bits[2],known[2];
    for(unsigned i=0;i<2;i++){left[i]=ctx->context->vector_bits[destination][i];lk[i]=ctx->context->vector_defined[destination][i];}
    litho_saturating128(left,lk,right,rk,bits,known,operation,width,0);
    for(unsigned i=0;i<2;i++){ctx->context->vector_bits[destination][i]=bits[i];ctx->context->vector_defined[destination][i]=known[i];}
}
";
