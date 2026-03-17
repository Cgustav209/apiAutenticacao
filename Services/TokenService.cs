using apiAutenticacao.Models;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace apiAutenticacao.Services
{
    //Classe responsavel por gerar o token Jwt
    //JWT = JSON Web Token
    public class TokenService
    {
       
        private readonly IConfiguration _configuration;

        public TokenService(IConfiguration configuration) {

            _configuration = configuration;
        }

        public string GerarToken(Usuario usuario) {

            // ! = afirma que o valor vai vim nulo
            // Recuperamos as informacoes de configuracao do JWT a partir do arquivo appsettings.json
            string chaveSecreta = _configuration["Jwt:Key"]!;
            string issuer = _configuration["Jwt:Issuer"]!;
            string audience = _configuration["Jwt:Audience"]!;
            // valor recebido de _configuration pelo Jwt é string
            // int.Parsse converte string para int
            int expiracaoHoras = int.Parse(_configuration["Jwt:ExpireHours"]!);

            // Symmetric é o valor q o json espera
            //Enconding = converte a chave para bytes pq espera uma chave em bytes
           var chaveBytes = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(chaveSecreta));

            //Definimos as credenciais de assinatura do token, utilizamos a chave secreta e o algoritmo de assinatura HMAC SHA256
            var credenciais = new SigningCredentials(chaveBytes, SecurityAlgorithms.HmacSha256);

            //Definimos as claims do token, que sao as informacoes que queremos incluir no token. As claims sao partes de chave-valor que representam informacoes sobre o usuario autenticado. No exmplo, estamos incluindo o email, nome e id do usuario, alem de im Jti (JWT ID) que e um id unico para o token

            var claims = new[]
            {
                new Claim(ClaimTypes.Email, usuario.Email),
                new Claim(ClaimTypes.Name, usuario.Nome),
                new Claim("id", usuario.Id.ToString()),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()) //Id unico do token
            };

            // Montamos o token com todas as informacoes necessarias, como o emissor, audiencia, claim, data de expiracao e credenciais de assinatura

            JwtSecurityToken token = new JwtSecurityToken(
                issuer: issuer,
                audience: audience,
                claims: claims,
                expires: DateTime.UtcNow.AddHours(expiracaoHoras),
                signingCredentials: credenciais
                );

            string tokenString = new JwtSecurityTokenHandler().WriteToken(token);

            return tokenString;
        }


    }
}