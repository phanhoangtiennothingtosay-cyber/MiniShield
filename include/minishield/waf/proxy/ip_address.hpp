#pragma once
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
namespace minishield::waf::proxy {
enum class IpFamily : std::uint8_t { V4, V6 };
struct IpAddress {
    IpFamily family = IpFamily::V4;
    std::array<std::uint8_t,16> bytes{};
    friend bool operator==(const IpAddress&,const IpAddress&)=default;
    [[nodiscard]] static bool parse(std::string_view input, IpAddress& output) noexcept {
        if(input.empty()||input.size()>45||input.find('%')!=std::string_view::npos)return false;
        if(input.find(':')==std::string_view::npos){
            std::array<std::uint8_t,4> v4{}; if(!parse_ipv4(input,v4))return false;
            output={}; output.family=IpFamily::V4;
            for(std::size_t i=0;i<4;++i)output.bytes[i]=v4[i]; return true;
        }
        std::array<std::uint16_t,8> groups{};
        const auto compression=input.find("::");
        if(compression==std::string_view::npos){
            std::size_t count=0; if(!parse_groups(input,true,groups,count)||count!=8)return false;
        }else{
            if(input.find("::",compression+2)!=std::string_view::npos)return false;
            const auto left=input.substr(0,compression),right=input.substr(compression+2);
            std::array<std::uint16_t,8> lg{},rg{}; std::size_t lc=0,rc=0;
            if(!parse_groups(left,false,lg,lc)||!parse_groups(right,true,rg,rc)||lc+rc>=8)return false;
            for(std::size_t i=0;i<lc;++i)groups[i]=lg[i];
            const auto start=8-rc; for(std::size_t i=0;i<rc;++i)groups[start+i]=rg[i];
        }
        output={}; output.family=IpFamily::V6;
        for(std::size_t i=0;i<8;++i){output.bytes[2*i]=static_cast<std::uint8_t>(groups[i]>>8U);output.bytes[2*i+1]=static_cast<std::uint8_t>(groups[i]&0xffU);}
        return true;
    }
    [[nodiscard]] std::string to_string() const {
        if(family==IpFamily::V4){std::string out;for(std::size_t i=0;i<4;++i){if(i)out.push_back('.');out+=std::to_string(bytes[i]);}return out;}
        std::array<std::uint16_t,8> g{};
        for(std::size_t i=0;i<8;++i)g[i]=static_cast<std::uint16_t>((static_cast<std::uint16_t>(bytes[2*i])<<8U)|bytes[2*i+1]);
        std::size_t best=8,len=1;
        for(std::size_t i=0;i<8;){if(g[i]){++i;continue;}auto start=i;while(i<8&&!g[i])++i;if(i-start>len){best=start;len=i-start;}}
        std::string out;
        for(std::size_t i=0;i<8;){if(i==best){out+="::";i+=len;if(i==8)break;continue;}if(!out.empty()&&out.back()!=':')out.push_back(':');char b[4]{};auto r=std::to_chars(b,b+sizeof(b),g[i],16);if(r.ec==std::errc{})out.append(b,r.ptr);++i;}
        return out;
    }
private:
    [[nodiscard]] static bool parse_ipv4(std::string_view in,std::array<std::uint8_t,4>& out) noexcept {
        std::size_t pos=0;
        for(std::size_t part=0;part<4;++part){
            auto end=in.find('.',pos);auto stop=end==std::string_view::npos?in.size():end;auto token=in.substr(pos,stop-pos);
            if(token.empty()||token.size()>3||(token.size()>1&&token.front()=='0'))return false;
            unsigned v=0;for(char raw:token){auto c=static_cast<unsigned char>(raw);if(c<'0'||c>'9')return false;v=v*10U+static_cast<unsigned>(c-'0');}
            if(v>255)return false;out[part]=static_cast<std::uint8_t>(v);
            if(part<3){if(end==std::string_view::npos)return false;pos=end+1;}else if(end!=std::string_view::npos)return false;
        }return true;
    }
    [[nodiscard]] static bool parse_groups(std::string_view part,bool allow_v4,std::array<std::uint16_t,8>& out,std::size_t& count) noexcept {
        count=0;if(part.empty())return true;std::size_t pos=0;
        while(pos<part.size()){
            auto end=part.find(':',pos);auto stop=end==std::string_view::npos?part.size():end;auto token=part.substr(pos,stop-pos);if(token.empty())return false;
            if(token.find('.')!=std::string_view::npos){
                if(!allow_v4||end!=std::string_view::npos||count>6)return false;std::array<std::uint8_t,4> v{};
                if(!parse_ipv4(token,v))return false;out[count++]=static_cast<std::uint16_t>((static_cast<unsigned>(v[0])<<8U)|v[1]);out[count++]=static_cast<std::uint16_t>((static_cast<unsigned>(v[2])<<8U)|v[3]);
            }else{
                if(token.size()>4||count>=8)return false;unsigned value=0;
                for(char raw:token){auto c=static_cast<unsigned char>(raw);unsigned d=0;if(c>='0'&&c<='9')d=c-'0';else if(c>='a'&&c<='f')d=c-'a'+10U;else if(c>='A'&&c<='F')d=c-'A'+10U;else return false;value=(value<<4U)|d;}
                out[count++]=static_cast<std::uint16_t>(value);
            }
            if(end==std::string_view::npos)break;pos=end+1;if(pos==part.size())return false;
        }return true;
    }
};
struct IpCidr {
    IpAddress network{}; std::uint8_t prefix=0;
    [[nodiscard]] static bool parse(std::string_view in,IpCidr& out) noexcept {
        auto slash=in.find('/');if(slash!=std::string_view::npos&&in.find('/',slash+1)!=std::string_view::npos)return false;
        IpAddress a;if(!IpAddress::parse(slash==std::string_view::npos?in:in.substr(0,slash),a))return false;
        const unsigned max=a.family==IpFamily::V4?32U:128U;unsigned p=max;
        if(slash!=std::string_view::npos){auto t=in.substr(slash+1);if(t.empty()||t.size()>3)return false;p=0;for(char raw:t){auto c=static_cast<unsigned char>(raw);if(c<'0'||c>'9')return false;p=p*10U+static_cast<unsigned>(c-'0');}if(p>max)return false;}
        out.network=a;out.prefix=static_cast<std::uint8_t>(p);const std::size_t width=a.family==IpFamily::V4?4U:16U;unsigned rem=p;
        for(std::size_t i=0;i<width;++i){const unsigned bits=rem>=8?8U:rem;const auto mask=bits==0?0U:(0xffU<<(8U-bits))&0xffU;out.network.bytes[i]&=static_cast<std::uint8_t>(mask);rem-=bits;}return true;
    }
    [[nodiscard]] bool contains(const IpAddress& a) const noexcept {
        if(network.family!=a.family)return false;const std::size_t width=a.family==IpFamily::V4?4U:16U;unsigned rem=prefix;
        for(std::size_t i=0;i<width;++i){const unsigned bits=rem>=8?8U:rem;const auto mask=static_cast<std::uint8_t>(bits==0?0U:(0xffU<<(8U-bits))&0xffU);if((network.bytes[i]&mask)!=(a.bytes[i]&mask))return false;rem-=bits;}return true;
    }
};
} // namespace minishield::waf::proxy
